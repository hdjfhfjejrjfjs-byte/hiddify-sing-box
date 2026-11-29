#ifndef HIDDIFY_RS_H
#define HIDDIFY_RS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *ptr;
    size_t len;
} HiddifyBuf;

void hiddify_rs_buf_free(HiddifyBuf buf);

typedef struct {
    uint8_t is_v6;
    uint8_t addr[16];
    uint16_t port;
} CEndpoint;

typedef struct {
    uint32_t seq_num;
    uint32_t ack_num;
    size_t payload_len;
    uint8_t has_ts;
    uint32_t ts_val;
    HiddifyBuf options;
} CParsedTcp;

int32_t hiddify_tlsspoof_client_hello(
    const uint8_t *sni_ptr,
    size_t sni_len,
    HiddifyBuf *out_buf,
    HiddifyBuf *out_err
);

int32_t hiddify_tlsspoof_encode_segment(
    CEndpoint src,
    CEndpoint dst,
    uint32_t seq_num,
    uint32_t ack_num,
    uint8_t invert_csum,
    const uint8_t *opts_ptr,
    size_t opts_len,
    const uint8_t *payload_ptr,
    size_t payload_len,
    HiddifyBuf *out_buf,
    HiddifyBuf *out_err
);

int32_t hiddify_tlsspoof_encode_frame(
    int32_t mode,
    CEndpoint src,
    CEndpoint dst,
    uint32_t send_next,
    uint32_t recv_next,
    uint32_t timestamp,
    const uint8_t *opts_ptr,
    size_t opts_len,
    const uint8_t *payload_ptr,
    size_t payload_len,
    uint8_t bsd_host_order_v4,
    HiddifyBuf *out_buf,
    HiddifyBuf *out_err
);

int32_t hiddify_tlsspoof_encode_tcp_only(
    int32_t mode,
    CEndpoint src,
    CEndpoint dst,
    uint32_t send_next,
    uint32_t recv_next,
    uint32_t timestamp,
    const uint8_t *payload_ptr,
    size_t payload_len,
    HiddifyBuf *out_buf,
    HiddifyBuf *out_err
);

int32_t hiddify_tlsspoof_parse_tcp(
    const uint8_t *pkt_ptr,
    size_t pkt_len,
    uint8_t is_v6,
    CParsedTcp *out_parsed
);

typedef struct {
    int32_t status;
    HiddifyBuf protocol;
    HiddifyBuf domain;
    HiddifyBuf client;
    HiddifyBuf context;
    HiddifyBuf error;
} CSniffResult;

void hiddify_sniff_free(CSniffResult res);

void hiddify_sniff_run(
    int32_t kind,
    const uint8_t *data_ptr,
    size_t data_len,
    const uint8_t *ctx_ptr,
    size_t ctx_len,
    CSniffResult *out_res
);

typedef ptrdiff_t (*CReadCallback)(uintptr_t ctx, uint8_t *dst, size_t len);

typedef struct {
    uint8_t is_v6;
    uint8_t addr[16];
    uint8_t bits;
} CRawPrefix;

int32_t hiddify_srs_read_to_srsm(
    const uint8_t *raw_ptr,
    size_t raw_len,
    HiddifyBuf *out_srsm,
    HiddifyBuf *out_err
);

int32_t hiddify_srs_validate_srsm(
    const uint8_t *data_ptr,
    size_t data_len,
    HiddifyBuf *out_err
);

int32_t hiddify_srs_write_from_srsm(
    const uint8_t *srsm_ptr,
    size_t srsm_len,
    uint8_t generate_version,
    HiddifyBuf *out_srs,
    HiddifyBuf *out_err
);

int32_t hiddify_srs_read_prefix_cb(
    uintptr_t ctx,
    CReadCallback cb,
    CRawPrefix *out_prefix,
    HiddifyBuf *out_err
);

void hiddify_srs_write_prefix(
    CRawPrefix p,
    HiddifyBuf *out_buf
);

int32_t hiddify_srs_read_strings_cb(
    uintptr_t ctx,
    CReadCallback cb,
    HiddifyBuf *out_packed,
    HiddifyBuf *out_err
);

void hiddify_srs_write_strings(
    uint8_t item_type,
    uint8_t has_type,
    const uint8_t *packed_ptr,
    size_t packed_len,
    HiddifyBuf *out_buf
);

int32_t hiddify_srs_read_u8s_cb(
    uintptr_t ctx,
    CReadCallback cb,
    HiddifyBuf *out_buf,
    HiddifyBuf *out_err
);

void hiddify_srs_write_u8s(
    uint8_t item_type,
    uint8_t has_type,
    const uint8_t *ptr,
    size_t len,
    HiddifyBuf *out_buf
);

int32_t hiddify_srs_read_u16s_cb(
    uintptr_t ctx,
    CReadCallback cb,
    HiddifyBuf *out_buf,
    HiddifyBuf *out_err
);

void hiddify_srs_write_u16s(
    uint8_t item_type,
    uint8_t has_type,
    const uint8_t *ptr,
    size_t count,
    HiddifyBuf *out_buf
);

int32_t hiddify_srs_read_ipset_cb(
    uintptr_t ctx,
    CReadCallback cb,
    HiddifyBuf *out_r4,
    HiddifyBuf *out_r6,
    HiddifyBuf *out_err
);

void hiddify_srs_write_ipset(
    const uint8_t *r4_ptr,
    size_t r4_count,
    const uint8_t *r6_ptr,
    size_t r6_count,
    HiddifyBuf *out_buf
);

int32_t hiddify_srs_read_route_addr_set_cb(
    uintptr_t ctx,
    CReadCallback cb,
    HiddifyBuf *out_inc,
    HiddifyBuf *out_exc,
    HiddifyBuf *out_err
);

void hiddify_srs_write_route_addr_set(
    const uint8_t *inc_ptr,
    size_t inc_count,
    const uint8_t *exc_ptr,
    size_t exc_count,
    HiddifyBuf *out_buf
);

int32_t hiddify_srs_build_srsm(
    uint8_t version,
    const uint8_t *rules_ptr,
    size_t rules_len,
    const uint8_t *blobs_ptr,
    size_t blobs_len,
    HiddifyBuf *out_srsm,
    HiddifyBuf *out_err
);

typedef struct {
    uintptr_t uplink_handle;
    uintptr_t downlink_handle;
    uint8_t symmetric;
    uint8_t up_is_ascii;
    uint8_t down_is_ascii;
    uint32_t hint;
    uint8_t up_hint_table[256];
    uint8_t down_hint_table[256];
} CSudokuTablePair;

int32_t hiddify_sudoku_parse_ascii_mode(
    const uint8_t *mode_ptr,
    size_t mode_len,
    HiddifyBuf *out_up,
    HiddifyBuf *out_down,
    HiddifyBuf *out_canon,
    HiddifyBuf *out_err
);

void hiddify_sudoku_generate_grids(HiddifyBuf *out_buf);

int32_t hiddify_sudoku_new_table_pair(
    const uint8_t *key_ptr,
    size_t key_len,
    const uint8_t *mode_ptr,
    size_t mode_len,
    const uint8_t *pat_ptr,
    size_t pat_len,
    CSudokuTablePair *out_pair,
    HiddifyBuf *out_err
);

void hiddify_sudoku_table_free(uintptr_t handle);

uintptr_t hiddify_sudoku_stream_new(uintptr_t table_handle, int32_t p_min, int32_t p_max);
void hiddify_sudoku_stream_free(uintptr_t handle);
void hiddify_sudoku_stream_encode(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_sudoku_stream_decode(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);

uintptr_t hiddify_sudoku_packed_new(uintptr_t table_handle, int32_t p_min, int32_t p_max);
void hiddify_sudoku_packed_free(uintptr_t handle);
void hiddify_sudoku_packed_set_seed(uintptr_t handle, int64_t seed);
void hiddify_sudoku_packed_encode(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
void hiddify_sudoku_packed_flush(uintptr_t handle, HiddifyBuf *out_buf);
int32_t hiddify_sudoku_packed_decode(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
void hiddify_sudoku_packed_on_eof(uintptr_t handle);

int32_t hiddify_sudoku_ed25519_gen(uint8_t (*out_priv)[32], uint8_t (*out_pub)[32], HiddifyBuf *out_err);
int32_t hiddify_sudoku_ed25519_split(const uint8_t *scalar_ptr, size_t scalar_len, HiddifyBuf *out_hex, HiddifyBuf *out_err);
int32_t hiddify_sudoku_ed25519_recover(const uint8_t *hex_ptr, size_t hex_len, uint8_t (*out_pub)[32], HiddifyBuf *out_err);

int32_t hiddify_sudoku_aead_new(const uint8_t *key_ptr, size_t key_len, const uint8_t *method_ptr, size_t method_len, uintptr_t *out_handle, uint8_t *out_is_none, HiddifyBuf *out_err);
void hiddify_sudoku_aead_free(uintptr_t handle);
int32_t hiddify_sudoku_aead_seal(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_sudoku_aead_open(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf, HiddifyBuf *out_err);

int32_t hiddify_sudoku_record_new(const uint8_t *method_ptr, size_t method_len, const uint8_t *send_ptr, size_t send_len, const uint8_t *recv_ptr, size_t recv_len, uintptr_t *out_handle, uint8_t *out_is_none, HiddifyBuf *out_err);
void hiddify_sudoku_record_free(uintptr_t handle);
int32_t hiddify_sudoku_record_rekey(uintptr_t handle, const uint8_t *send_ptr, size_t send_len, const uint8_t *recv_ptr, size_t recv_len, HiddifyBuf *out_err);
int32_t hiddify_sudoku_record_seal(uintptr_t handle, const uint8_t *ptr, size_t len, int64_t key_update_after_bytes, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_sudoku_record_open(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf, HiddifyBuf *out_err);

#ifdef __cplusplus
}
#endif

#endif // HIDDIFY_RS_H
