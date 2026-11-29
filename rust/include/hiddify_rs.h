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

// --- VLESS Encryption FFI ---
int32_t hiddify_vless_parse_padding(const uint8_t *pad_ptr, size_t pad_len, HiddifyBuf *out_lens, HiddifyBuf *out_gaps, HiddifyBuf *out_err);
void hiddify_vless_create_padding(const uint8_t *lens_ptr, size_t lens_len, const uint8_t *gaps_ptr, size_t gaps_len, size_t *out_total, HiddifyBuf *out_lens, HiddifyBuf *out_gaps_ms);
void hiddify_vless_increase_nonce(uint8_t *nonce);
void hiddify_vless_encode_header(uint8_t *hdr, size_t l);
int32_t hiddify_vless_decode_header(const uint8_t *hdr, size_t *out_len);

uintptr_t hiddify_vless_cipher_new(const uint8_t *ctx_ptr, size_t ctx_len, const uint8_t *key_ptr, size_t key_len, uint8_t use_aes);
void hiddify_vless_cipher_free(uintptr_t handle);
void hiddify_vless_cipher_seal(uintptr_t handle, const uint8_t *nonce_ptr, const uint8_t *pt_ptr, size_t pt_len, const uint8_t *aad_ptr, size_t aad_len, HiddifyBuf *out_buf);
int32_t hiddify_vless_cipher_open(uintptr_t handle, const uint8_t *nonce_ptr, const uint8_t *ct_ptr, size_t ct_len, const uint8_t *aad_ptr, size_t aad_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);

int32_t hiddify_vless_ctr_new(const uint8_t *key_ptr, size_t key_len, const uint8_t *iv_ptr, size_t iv_len, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_vless_ctr_free(uintptr_t handle);
void hiddify_vless_ctr_xor(uintptr_t handle, uint8_t *ptr, size_t len);
void hiddify_vless_ctr_process_headers(uintptr_t handle, uint8_t is_write, size_t *skip, uint8_t *hdr_buf, uint8_t *hdr_len, uint8_t *data_ptr, size_t data_len);

int32_t hiddify_vless_client_new(const uint8_t *keys_ptr, size_t keys_len, uint32_t xor_mode, uint32_t seconds, const uint8_t *pad_ptr, size_t pad_len, uintptr_t *out_handle, HiddifyBuf *out_hash32s, size_t *out_relays_len, HiddifyBuf *out_lens, HiddifyBuf *out_gaps, HiddifyBuf *out_err);
void hiddify_vless_client_free(uintptr_t handle);
int32_t hiddify_vless_client_begin(uintptr_t handle, uint8_t use_aes, uint8_t has_ticket, const uint8_t *pfs_ptr, size_t pfs_len, const uint8_t *ticket_ptr, uint8_t *out_is_0rtt, uint8_t *out_iv, HiddifyBuf *out_united_key, HiddifyBuf *out_wire, HiddifyBuf *out_gaps_ms, uintptr_t *out_sub_handle, HiddifyBuf *out_err);
void hiddify_vless_client_pending_free(uintptr_t handle);
int32_t hiddify_vless_client_finish_1rtt(uintptr_t pending_handle, const uint8_t *reply_ptr, size_t reply_len, uint8_t *out_iv, HiddifyBuf *out_united_key, HiddifyBuf *out_pfs_key, uint8_t *out_ticket, size_t *out_seconds, size_t *out_peer_pad_len, uintptr_t *out_write_cipher, uint8_t *out_write_nonce, uintptr_t *out_peer_cipher, uint8_t *out_peer_nonce, HiddifyBuf *out_err);

int32_t hiddify_vless_server_new(const uint8_t *skeys_ptr, size_t skeys_len, uint32_t xor_mode, int64_t seconds_from, int64_t seconds_to, const uint8_t *pad_ptr, size_t pad_len, uintptr_t *out_handle, HiddifyBuf *out_pkeys_packed, HiddifyBuf *out_hash32s, size_t *out_relays_len, HiddifyBuf *out_lens, HiddifyBuf *out_gaps, HiddifyBuf *out_err);
void hiddify_vless_server_free(uintptr_t handle);
void hiddify_vless_server_prune(uintptr_t handle, int64_t minute);
int32_t hiddify_vless_server_stage1(uintptr_t handle, const uint8_t *iv_relays_ptr, size_t iv_relays_len, const uint8_t *enc_len_ptr, size_t enc_len_len, uintptr_t *out_stage1_handle, size_t *out_length, HiddifyBuf *out_err);
void hiddify_vless_server_stage1_free(uintptr_t handle);
int32_t hiddify_vless_server_finish_0rtt(uintptr_t handle, uintptr_t stage1_handle, const uint8_t *enc_ticket_ptr, size_t enc_ticket_len, uint8_t *out_expired, uint8_t *out_iv, uint8_t *out_use_aes, HiddifyBuf *out_united_key, uint8_t *out_pre_write, uintptr_t *out_write_cipher, uintptr_t *out_peer_cipher, HiddifyBuf *out_noise, HiddifyBuf *out_err);
int32_t hiddify_vless_server_finish_1rtt_hello(uintptr_t handle, uintptr_t stage1_handle, const uint8_t *enc_pfs_ptr, size_t enc_pfs_len, int64_t now_sec, uint8_t *out_iv, uint8_t *out_ticket, uint8_t *out_use_aes, HiddifyBuf *out_united_key, uintptr_t *out_write_cipher, uint8_t *out_write_nonce, uintptr_t *out_peer_cipher, uint8_t *out_peer_nonce, HiddifyBuf *out_chunks, HiddifyBuf *out_gaps_ms, uintptr_t *out_nfs_aead_handle, HiddifyBuf *out_err);
void hiddify_vless_nfs_aead_free(uintptr_t handle);
int32_t hiddify_vless_nfs_aead_open_len(uintptr_t handle, const uint8_t *enc_len_ptr, size_t enc_len_len, size_t *out_pad_len, HiddifyBuf *out_err);
int32_t hiddify_vless_nfs_aead_verify_pad(uintptr_t handle, const uint8_t *enc_pad_ptr, size_t enc_pad_len, HiddifyBuf *out_err);

// --- mKCP ARQ FFI ---
typedef struct {
    uint8_t kind;
    uint16_t conv;
    uint8_t cmd;
    uint8_t option;
    uint32_t u32_a;
    uint32_t u32_b;
    uint32_t u32_c;
    size_t consumed;
    HiddifyBuf payload;
} CKcpParsedSegment;

int32_t hiddify_kcp_parse_segment(const uint8_t *buf_ptr, size_t buf_len, CKcpParsedSegment *out_seg);
void hiddify_kcp_serialize_data(uint8_t *dst_ptr, size_t dst_len, uint16_t conv, uint8_t option, uint32_t timestamp, uint32_t number, uint32_t sending_next, const uint8_t *payload_ptr, size_t payload_len);
void hiddify_kcp_serialize_ack(uint8_t *dst_ptr, size_t dst_len, uint16_t conv, uint8_t option, uint32_t receiving_window, uint32_t receiving_next, uint32_t timestamp, const uint32_t *nums_ptr, size_t nums_len);
void hiddify_kcp_serialize_cmd(uint8_t *dst_ptr, size_t dst_len, uint16_t conv, uint8_t cmd, uint8_t option, uint32_t sending_next, uint32_t receiving_next, uint32_t peer_rto);

uintptr_t hiddify_kcp_send_new(uint32_t sending_in_flight, uint32_t sending_buf_size, uint32_t cwnd_mult);
void hiddify_kcp_send_free(uintptr_t handle);
void hiddify_kcp_send_release(uintptr_t handle);
uint8_t hiddify_kcp_send_push(uintptr_t handle, const uint8_t *ptr, size_t len);
void hiddify_kcp_send_process_receiving_next(uintptr_t handle, uint32_t next_num);
void hiddify_kcp_send_process_ack(uintptr_t handle, uint32_t current, uint32_t recv_win, uint32_t recv_next, uint32_t timestamp, const uint32_t *nums_ptr, size_t nums_len, uint32_t rto, uint8_t *out_has_rtt, uint32_t *out_rtt);
void hiddify_kcp_send_flush(uintptr_t handle, uint32_t current, uint32_t rto, uint16_t conv, uint8_t option, HiddifyBuf *out_segments, uint8_t *out_ping);
void hiddify_kcp_send_close_write(uintptr_t handle);
uint8_t hiddify_kcp_send_is_empty(uintptr_t handle);
uint32_t hiddify_kcp_send_first_unacked(uintptr_t handle);

uintptr_t hiddify_kcp_recv_new(uint32_t window_size, uint32_t mss_plus_overhead);
void hiddify_kcp_recv_free(uintptr_t handle);
void hiddify_kcp_recv_process_sending_next(uintptr_t handle, uint32_t num);
void hiddify_kcp_recv_process_segment(uintptr_t handle, uint32_t number, uint32_t timestamp, uint32_t sending_next, const uint8_t *payload_ptr, size_t payload_len);
void hiddify_kcp_recv_drain(uintptr_t handle, HiddifyBuf *out_chunks);
uint8_t hiddify_kcp_recv_is_data_available(uintptr_t handle);
uint32_t hiddify_kcp_recv_next_number(uintptr_t handle);
uint8_t hiddify_kcp_recv_update_necessary(uintptr_t handle);
void hiddify_kcp_recv_flush_acks(uintptr_t handle, uint32_t current, uint32_t rto, uint16_t conv, uint8_t option, HiddifyBuf *out_segments);

// --- Rating & Edgescan FFI ---
int32_t hiddify_rating_clamp(int32_t v);
int32_t hiddify_rating_add(int32_t s, int32_t delta);
double hiddify_rating_weight(int32_t s);
void hiddify_rating_sort_indices(const int32_t *scores_ptr, size_t count, uint32_t *out_indices);
void hiddify_rating_order_indices(const int32_t *scores_ptr, size_t count, uint32_t *out_indices);

uint64_t hiddify_edgescan_permute(uint64_t k, uint64_t size, uint64_t seed);
uint64_t hiddify_edgescan_rand_u64(void);
double hiddify_edgescan_rand_f64(void);
size_t hiddify_edgescan_pick(const int32_t *scores_ptr, size_t count);
void hiddify_edgescan_random_addr_in(uint8_t is_v6, const uint8_t *addr_ptr, uint8_t bits, uint8_t *out_addr);

uintptr_t hiddify_edgescan_space_new(const uint8_t *packed_ptr, size_t packed_len, const uint16_t *ports_ptr, size_t ports_len, int32_t block_bits4, int32_t block_bits6, HiddifyBuf *out_meta);
void hiddify_edgescan_space_free(uintptr_t handle);
uint8_t hiddify_edgescan_space_at(uintptr_t handle, size_t set_idx, uint64_t index, uint64_t seed, uint8_t *out_is_v6, uint8_t *out_addr, uint16_t *out_port);

int32_t hiddify_edgescan_marshal_compact(const uint8_t *packed_ptr, size_t packed_len, HiddifyBuf *out_json, HiddifyBuf *out_err);
int32_t hiddify_edgescan_unmarshal_compact(const uint8_t *json_ptr, size_t json_len, HiddifyBuf *out_packed);

// --- AdGuard & Geosite FFI ---
int32_t hiddify_adguard_to_options(const uint8_t *ptr, size_t len, HiddifyBuf *out_packed, size_t *out_valid, size_t *out_ignored, HiddifyBuf *out_err);
void hiddify_adguard_from_options(const uint8_t *packed_ptr, size_t packed_len, HiddifyBuf *out_buf);

int32_t hiddify_geosite_read_metadata_cb(uintptr_t ctx, CReadCallback cb, uint64_t *out_meta_offset, HiddifyBuf *out_packed_entries, HiddifyBuf *out_err);
int32_t hiddify_geosite_read_items_cb(uintptr_t ctx, CReadCallback cb, size_t item_count, HiddifyBuf *out_packed_items, HiddifyBuf *out_err);
void hiddify_geosite_write_all(const uint8_t *packed_ptr, size_t packed_len, HiddifyBuf *out_buf);
void hiddify_geosite_write_string(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_geosite_read_string_cb(uintptr_t ctx, CReadCallback cb, HiddifyBuf *out_buf, HiddifyBuf *out_err);

// --- JA3 & Simple-Obfs FFI ---
int32_t hiddify_ja3_compute(const uint8_t *ptr, size_t len, HiddifyBuf *out_packed, HiddifyBuf *out_err);
void hiddify_ja3_md5_hex(const uint8_t *ptr, size_t len, HiddifyBuf *out_hex);

void hiddify_obfs_tls_client_hello(const uint8_t *data_ptr, size_t data_len, const uint8_t *srv_ptr, size_t srv_len, uint32_t now_unix, HiddifyBuf *out_buf);
void hiddify_obfs_tls_server_hello(const uint8_t *data_ptr, size_t data_len, uint32_t now_unix, HiddifyBuf *out_buf);
void hiddify_obfs_tls_app_data(const uint8_t *data_ptr, size_t data_len, HiddifyBuf *out_buf);
int32_t hiddify_obfs_tls_parse_hello(const uint8_t *hello_ptr, size_t hello_len, HiddifyBuf *out_payload, HiddifyBuf *out_sni);

void hiddify_obfs_http_url_host(const uint8_t *host_ptr, size_t host_len, HiddifyBuf *out_buf);
int32_t hiddify_obfs_http_request(const uint8_t *host_ptr, size_t host_len, const uint8_t *port_ptr, size_t port_len, const uint8_t *body_ptr, size_t body_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
void hiddify_obfs_http_response(const uint8_t *date_ptr, size_t date_len, HiddifyBuf *out_buf);
uint8_t hiddify_obfs_host_allowed(const uint8_t *host_ptr, size_t host_len, const uint8_t *allowed_packed_ptr, size_t allowed_packed_len);
int32_t hiddify_obfs_http_validate_request(const uint8_t *hdr_ptr, size_t hdr_len, const uint8_t *allowed_packed_ptr, size_t allowed_packed_len, size_t *out_content_len);

// --- Call Tunnel & Sudoku KIP FFI ---
typedef struct {
    uint8_t has_frame;
    uint8_t keepalive;
    uint8_t self_echo;
    uint8_t peer_restart;
    uint32_t peer_epoch;
    HiddifyBuf payload;
} CTunnelDecodeResult;

void hiddify_tunnel_derive_secret(const uint8_t *link_ptr, size_t link_len, uint8_t *out_has_secret, HiddifyBuf *out_buf);
int32_t hiddify_tunnel_obf_new(const uint8_t *secret_ptr, size_t secret_len, uintptr_t *out_handle, uint32_t *out_epoch, HiddifyBuf *out_err);
void hiddify_tunnel_obf_free(uintptr_t handle);
void hiddify_tunnel_obf_encode_keepalive(uintptr_t handle, ptrdiff_t pad_len, HiddifyBuf *out_buf);
int32_t hiddify_tunnel_obf_encode_data(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_tunnel_obf_encrypt_payload(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_tunnel_obf_decrypt_payload(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
void hiddify_tunnel_obf_decode(uintptr_t handle, const uint8_t *ptr, size_t len, CTunnelDecodeResult *out_res);

void hiddify_tunnel_encode_frame(uint32_t conn_id, uint8_t msg_type, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
void hiddify_tunnel_encode_vp8_config(int32_t fps, int32_t batch, int32_t track_count, HiddifyBuf *out_buf);
int32_t hiddify_tunnel_decode_vp8_config(const uint8_t *ptr, size_t len, uint16_t *out_fps, uint16_t *out_batch, uint16_t *out_tracks);
uint8_t hiddify_tunnel_looks_like_relay_frame(const uint8_t *ptr, size_t len);
void hiddify_tunnel_decode_frame_spans(const uint8_t *ptr, size_t len, HiddifyBuf *out_spans);

int32_t hiddify_kip_encode_msg(uint8_t typ, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_kip_decode_header(const uint8_t *hdr_ptr, uint8_t *out_typ, size_t *out_len, HiddifyBuf *out_err);
void hiddify_kip_user_hash(const uint8_t *psk_ptr, size_t psk_len, uint8_t *out_hash);
void hiddify_kip_user_hash_hex(const uint8_t *psk_ptr, size_t psk_len, HiddifyBuf *out_hex);
void hiddify_kip_client_hello_encode(int64_t ts_unix, const uint8_t *user_hash_ptr, const uint8_t *nonce_ptr, const uint8_t *pub_ptr, uint32_t features, uint32_t table_hint, uint8_t has_table_hint, HiddifyBuf *out_buf);
int32_t hiddify_kip_client_hello_decode(const uint8_t *ptr, size_t len, int64_t *out_ts_unix, uint8_t *out_user_hash, uint8_t *out_nonce, uint8_t *out_pub, uint32_t *out_features, uint32_t *out_table_hint, uint8_t *out_has_hint, HiddifyBuf *out_err);
void hiddify_kip_server_hello_encode(const uint8_t *nonce_ptr, const uint8_t *pub_ptr, uint32_t selected_feats, HiddifyBuf *out_buf);
int32_t hiddify_kip_server_hello_decode(const uint8_t *ptr, size_t len, uint8_t *out_nonce, uint8_t *out_pub, uint32_t *out_selected_feats, HiddifyBuf *out_err);

void hiddify_kip_derive_psk_bases(const uint8_t *psk_ptr, size_t psk_len, uint8_t *out_c2s, uint8_t *out_s2c);
int32_t hiddify_kip_derive_session_bases(const uint8_t *psk_ptr, size_t psk_len, const uint8_t *shared_ptr, size_t shared_len, const uint8_t *nonce_ptr, uint8_t *out_c2s, uint8_t *out_s2c, HiddifyBuf *out_err);
int32_t hiddify_kip_x25519_shared(const uint8_t *priv_ptr, size_t priv_len, const uint8_t *pub_ptr, size_t pub_len, uint8_t *out_shared, HiddifyBuf *out_err);
int32_t hiddify_kip_encode_address(const uint8_t *addr_ptr, size_t addr_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_kip_decode_address(const uint8_t *wire_ptr, size_t wire_len, HiddifyBuf *out_str, HiddifyBuf *out_err);

uintptr_t hiddify_kip_replay_new(void);
void hiddify_kip_replay_free(uintptr_t handle);
uint8_t hiddify_kip_replay_allow(uintptr_t handle, const uint8_t *user_ptr, size_t user_len, const uint8_t *nonce_ptr, int64_t now_sec, int32_t now_nsec, int64_t ttl_ns);

void hiddify_httpmask_normalize_root(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
void hiddify_httpmask_join_root(const uint8_t *root_ptr, size_t root_len, const uint8_t *path_ptr, size_t path_len, HiddifyBuf *out_buf);
uint8_t hiddify_httpmask_strip_root(const uint8_t *root_ptr, size_t root_len, const uint8_t *full_ptr, size_t full_len, HiddifyBuf *out_buf);
uint8_t hiddify_httpmask_auth_derive_key(const uint8_t *key_ptr, size_t key_len, uint8_t *out_key);
void hiddify_httpmask_auth_sign(const uint8_t *auth_key_ptr, const uint8_t *mode_ptr, size_t mode_len, const uint8_t *method_ptr, size_t method_len, const uint8_t *path_ptr, size_t path_len, int64_t ts, uint8_t *out_sig);
void hiddify_httpmask_auth_token(const uint8_t *auth_key_ptr, const uint8_t *mode_ptr, size_t mode_len, const uint8_t *method_ptr, size_t method_len, const uint8_t *path_ptr, size_t path_len, int64_t now_unix, HiddifyBuf *out_tok);
uint8_t hiddify_httpmask_auth_verify(const uint8_t *auth_key_ptr, int64_t skew_sec, const uint8_t *val_ptr, size_t val_len, const uint8_t *mode_ptr, size_t mode_len, const uint8_t *method_ptr, size_t method_len, const uint8_t *path_ptr, size_t path_len, int64_t now_unix);
uint8_t hiddify_httpmask_looks_like_http(const uint8_t *ptr, size_t len);
uint8_t hiddify_httpmask_validate_req_line(const uint8_t *ptr, size_t len);
void hiddify_httpmask_random_req_header(const uint8_t *host_ptr, size_t host_len, const uint8_t *root_ptr, size_t root_len, HiddifyBuf *out_buf);
void hiddify_httpmask_trim_port(const uint8_t *host_ptr, size_t host_len, HiddifyBuf *out_buf);

// --- Report Sanitize, STUN & MASQUE/HTTP Capsule FFI ---
void hiddify_sanitize_report_text(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);

int32_t hiddify_tlsfragment_index_sni(const uint8_t *ptr, size_t len, size_t *out_index, size_t *out_length, size_t *out_ext_list_len_idx, HiddifyBuf *out_sni);
int32_t hiddify_tlstricks_parse_range(const uint8_t *ptr, size_t len, int32_t *out_from, int32_t *out_to, HiddifyBuf *out_err);
void hiddify_tlstricks_randomize_sni(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_tlstricks_padding_len(int32_t min_len, int32_t max_len);

typedef struct {
    uint8_t valid;
    uint8_t is_v6;
    uint8_t ip[16];
    uint16_t port;
} CStunAddr;

typedef struct {
    CStunAddr xor_mapped;
    CStunAddr mapped;
    CStunAddr other;
} CStunParsed;

void hiddify_stun_new_txid(uint8_t *out_txid);
void hiddify_stun_build_request(const uint8_t *txid_ptr, uint8_t has_change, uint8_t change_flags, HiddifyBuf *out_buf);
uint8_t hiddify_stun_matches_txid(const uint8_t *pkt_ptr, size_t pkt_len, const uint8_t *txid_ptr);
int32_t hiddify_stun_parse_response(const uint8_t *pkt_ptr, size_t pkt_len, const uint8_t *txid_ptr, CStunParsed *out_parsed, HiddifyBuf *out_err);

size_t hiddify_quic_varint_len(uint64_t val);
size_t hiddify_quic_put_varint(uint8_t *dst_ptr, size_t dst_len, uint64_t val);
uint8_t hiddify_quic_decode_varint(const uint8_t *ptr, size_t len, uint64_t *out_val, size_t *out_consumed);
void hiddify_masque_encode_capsule(uint64_t capsule_type, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_masque_parse_addresses(const uint8_t *ptr, size_t len, HiddifyBuf *out_packed, HiddifyBuf *out_err);
void hiddify_masque_encode_address_capsule(uint64_t capsule_type, const uint8_t *packed_ptr, size_t count, HiddifyBuf *out_buf);
int32_t hiddify_masque_parse_routes(const uint8_t *ptr, size_t len, HiddifyBuf *out_packed, HiddifyBuf *out_err);
void hiddify_masque_encode_route_capsule(const uint8_t *packed_ptr, size_t count, HiddifyBuf *out_buf);
void hiddify_masque_ranges_from_prefixes(const uint8_t *packed_ptr, size_t count, uint8_t protocol, HiddifyBuf *out_packed_routes);

typedef struct {
    uint8_t matched;
    uint8_t has_prefix;
    uint8_t is_v6;
    uint8_t prefix_addr[16];
    uint8_t prefix_bits;
    uint8_t protocol;
    HiddifyBuf domain;
} CMasqueScope;

int32_t hiddify_masque_template_new(const uint8_t *path_ptr, size_t path_len, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_masque_template_free(uintptr_t handle);
void hiddify_masque_template_expand(uintptr_t handle, HiddifyBuf *out_buf);
int32_t hiddify_masque_template_match(uintptr_t handle, const uint8_t *escaped_path_ptr, size_t escaped_path_len, const uint8_t *query_ptr, size_t query_len, CMasqueScope *out_scope, HiddifyBuf *out_err);

#ifdef __cplusplus
}
#endif

#endif // HIDDIFY_RS_H
