use std::collections::VecDeque;

pub const SLAB_SIZE: usize = 32 << 10;
pub const SLAB_CHUNK_SLABS: usize = 32;
pub const SLAB_CHUNK_SIZE: usize = SLAB_CHUNK_SLABS * SLAB_SIZE;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum SlabState {
    Fresh = 0,
    Live = 1,
    Cached = 2,
    Reusable = 3,
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "linux"))]
fn page_size() -> usize {
    let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if sz > 0 { sz as usize } else { 4096 }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "linux"))]
pub unsafe fn region_map(size: usize) -> (*mut u8, usize) {
    let ps = page_size();
    let aligned = (size + ps - 1) & !(ps - 1);
    #[cfg(target_os = "linux")]
    let flags = libc::MAP_ANON | libc::MAP_PRIVATE | libc::MAP_NORESERVE;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let flags = libc::MAP_ANON | libc::MAP_PRIVATE;

    let ptr = libc::mmap(
        std::ptr::null_mut(),
        aligned,
        libc::PROT_READ | libc::PROT_WRITE,
        flags,
        -1,
        0,
    );
    if ptr == libc::MAP_FAILED {
        panic!("hiddify-tun: mmap failed");
    }
    (ptr as *mut u8, aligned)
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux")))]
pub unsafe fn region_map(size: usize) -> (*mut u8, usize) {
    let mut v = vec![0u8; size].into_boxed_slice();
    let ptr = v.as_mut_ptr();
    std::mem::forget(v);
    (ptr, size)
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "linux"))]
pub unsafe fn region_unmap(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        libc::munmap(ptr as *mut libc::c_void, len);
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux")))]
pub unsafe fn region_unmap(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len));
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub unsafe fn region_park(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_FREE_REUSABLE);
    }
}

#[cfg(target_os = "linux")]
pub unsafe fn region_park(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_DONTNEED);
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux")))]
pub unsafe fn region_park(_ptr: *mut u8, _len: usize) {}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub unsafe fn region_reuse(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_FREE_REUSE);
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub unsafe fn region_reuse(_ptr: *mut u8, _len: usize) {}

struct SlabChunk {
    base: usize,
    ptr: *mut u8,
    len: usize,
    states: [SlabState; SLAB_CHUNK_SLABS],
    live: usize,
    cached: usize,
    reusable: usize,
    fresh: usize,
}

impl SlabChunk {
    unsafe fn new() -> Self {
        let (ptr, len) = region_map(SLAB_CHUNK_SIZE);
        Self {
            base: ptr as usize,
            ptr,
            len,
            states: [SlabState::Fresh; SLAB_CHUNK_SLABS],
            live: 0,
            cached: 0,
            reusable: 0,
            fresh: SLAB_CHUNK_SLABS,
        }
    }

    fn idle(&self) -> bool {
        self.live == 0 && self.cached == 0
    }

    unsafe fn slab_ptr(&self, idx: usize) -> *mut u8 {
        self.ptr.add(idx * SLAB_SIZE)
    }

    unsafe fn take(&mut self, state: SlabState) -> Option<*mut u8> {
        for idx in 0..SLAB_CHUNK_SLABS {
            if self.states[idx] != state {
                continue;
            }
            match state {
                SlabState::Reusable => {
                    self.reusable -= 1;
                    region_reuse(self.slab_ptr(idx), SLAB_SIZE);
                }
                SlabState::Fresh => {
                    self.fresh -= 1;
                }
                _ => {}
            }
            self.states[idx] = SlabState::Live;
            self.live += 1;
            return Some(self.slab_ptr(idx));
        }
        None
    }
}

pub struct ArenaSlabStore {
    chunks: Vec<SlabChunk>,
    cached: VecDeque<*mut u8>,
    low_water: usize,
    closed: bool,
}

unsafe impl Send for ArenaSlabStore {}

impl ArenaSlabStore {
    pub fn new(low_water: usize) -> Self {
        Self {
            chunks: Vec::new(),
            cached: VecDeque::with_capacity(low_water),
            low_water,
            closed: false,
        }
    }

    fn locate(&self, slab: *mut u8) -> (usize, usize) {
        let addr = slab as usize;
        let pos = match self.chunks.binary_search_by_key(&addr, |c| c.base) {
            Ok(p) => p,
            Err(p) => p - 1,
        };
        let idx = (addr - self.chunks[pos].base) / SLAB_SIZE;
        (pos, idx)
    }

    pub unsafe fn acquire(&mut self) -> *mut u8 {
        if let Some(slab) = self.cached.pop_back() {
            let (cidx, idx) = self.locate(slab);
            let chunk = &mut self.chunks[cidx];
            chunk.states[idx] = SlabState::Live;
            chunk.cached -= 1;
            chunk.live += 1;
            return slab;
        }
        for chunk in &mut self.chunks {
            if chunk.reusable > 0 {
                if let Some(p) = chunk.take(SlabState::Reusable) {
                    return p;
                }
            }
        }
        for chunk in &mut self.chunks {
            if chunk.fresh > 0 {
                if let Some(p) = chunk.take(SlabState::Fresh) {
                    return p;
                }
            }
        }
        let mut chunk = SlabChunk::new();
        let slab = chunk.take(SlabState::Fresh).unwrap();
        let pos = self
            .chunks
            .binary_search_by_key(&chunk.base, |c| c.base)
            .unwrap_or_else(|p| p);
        self.chunks.insert(pos, chunk);
        slab
    }

    unsafe fn park(&mut self, cidx: usize, idx: usize) {
        let chunk = &mut self.chunks[cidx];
        region_park(chunk.slab_ptr(idx), SLAB_SIZE);
        chunk.states[idx] = SlabState::Reusable;
        chunk.reusable += 1;
    }

    unsafe fn trim(&mut self, cidx: usize) {
        if !self.chunks[cidx].idle() {
            return;
        }
        if !self.closed {
            let idle = self.chunks.iter().filter(|c| c.idle()).count();
            if idle <= 1 {
                return;
            }
        }
        let chunk = self.chunks.remove(cidx);
        region_unmap(chunk.ptr, chunk.len);
    }

    pub unsafe fn release(&mut self, slab: *mut u8, discard: bool) {
        let (cidx, idx) = self.locate(slab);
        self.chunks[cidx].live -= 1;
        if discard || self.closed {
            self.park(cidx, idx);
            self.trim(cidx);
            return;
        }
        self.chunks[cidx].states[idx] = SlabState::Cached;
        self.chunks[cidx].cached += 1;
        self.cached.push_back(slab);
        if self.cached.len() <= self.low_water {
            return;
        }
        if let Some(oldest) = self.cached.pop_front() {
            let (ocidx, oidx) = self.locate(oldest);
            self.chunks[ocidx].cached -= 1;
            self.park(ocidx, oidx);
            self.trim(ocidx);
        }
    }

    pub unsafe fn purge(&mut self) {
        while let Some(slab) = self.cached.pop_front() {
            let (cidx, idx) = self.locate(slab);
            self.chunks[cidx].cached -= 1;
            self.park(cidx, idx);
        }
        for cidx in (0..self.chunks.len()).rev() {
            self.trim(cidx);
        }
    }

    pub unsafe fn close(&mut self) {
        self.closed = true;
        self.purge();
    }
}

impl Drop for ArenaSlabStore {
    fn drop(&mut self) {
        unsafe {
            self.close();
            for chunk in self.chunks.drain(..) {
                region_unmap(chunk.ptr, chunk.len);
            }
        }
    }
}
