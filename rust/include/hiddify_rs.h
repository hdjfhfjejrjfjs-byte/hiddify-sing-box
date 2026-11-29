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

// --- WARP probe, QUIC Initial & AWG noise packets FFI ---
int32_t hiddify_wg_derive_pubkey(const uint8_t *priv_ptr, size_t priv_len, uint8_t *out_pub32, HiddifyBuf *out_err);
int32_t hiddify_wg_probe_init(const uint8_t *static_priv32, const uint8_t *static_pub32, const uint8_t *peer_pub32, int64_t now_unix, uint32_t now_nanos, uintptr_t *out_handle, uint8_t *out_pkt148, HiddifyBuf *out_err);
void hiddify_wg_probe_free(uintptr_t handle);
int32_t hiddify_wg_probe_verify(uintptr_t handle, const uint8_t *pkt_ptr, size_t pkt_len, uint8_t *out_matched, HiddifyBuf *out_err);
int32_t hiddify_quic_initial_packets(const uint8_t *sni_ptr, size_t sni_len, ptrdiff_t count, HiddifyBuf *out_packed, HiddifyBuf *out_err);
void hiddify_quic_client_initial_keys(const uint8_t *dcid_ptr, size_t dcid_len, uint8_t *out_key16, uint8_t *out_iv12, uint8_t *out_hp16);
int32_t hiddify_quic_header_mask(const uint8_t *hp_ptr, size_t hp_len, const uint8_t *sample_ptr, size_t sample_len, uint8_t *out_mask16, HiddifyBuf *out_err);
int32_t hiddify_wg_expand_packet(const uint8_t *tmpl_ptr, size_t tmpl_len, uint32_t now_unix, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_wg_build_fake_packets(uint8_t enabled, int32_t count_from, int32_t count_to, int32_t size_from, int32_t size_to, int32_t delay_from, int32_t delay_to, const uint8_t *mode_ptr, size_t mode_len, const uint8_t *tmpl_packed_ptr, size_t tmpl_packed_len, const uint8_t *sni_ptr, size_t sni_len, const uint8_t *header_ptr, size_t header_len, uint8_t no_modify, uint32_t now_unix, HiddifyBuf *out_packed, HiddifyBuf *out_err);
int32_t hiddify_wg_validate_fake_templates(const uint8_t *tmpl_packed_ptr, size_t tmpl_packed_len, uint32_t now_unix, HiddifyBuf *out_err);
int64_t hiddify_wg_rand_between(int64_t from, int64_t to);

// --- Domain succinct set, AdGuard matcher & IPSet FFI ---
typedef struct {
    const uint64_t *leaves_ptr;
    size_t leaves_len;
    const uint64_t *bitmap_ptr;
    size_t bitmap_len;
    const uint8_t *labels_ptr;
    size_t labels_len;
    const int32_t *ranks_ptr;
    size_t ranks_len;
    const int32_t *selects_ptr;
    size_t selects_len;
    uint8_t is_borrowed;
} CDomainMmapSlices;

void hiddify_domain_matcher_new(const uint8_t *domains_packed_ptr, size_t domains_packed_len, const uint8_t *suffix_packed_ptr, size_t suffix_packed_len, uint8_t legacy, uintptr_t *out_handle);
int32_t hiddify_domain_matcher_from_parts(const uint64_t *leaves_ptr, size_t leaves_len, const uint64_t *bm_ptr, size_t bm_len, const uint8_t *labels_ptr, size_t labels_len, uintptr_t *out_handle, HiddifyBuf *out_err);
int32_t hiddify_domain_matcher_from_mmap(CDomainMmapSlices raw, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_domain_matcher_free(uintptr_t handle);
uint8_t hiddify_domain_matcher_match(uintptr_t handle, const uint8_t *dom_ptr, size_t dom_len);
void hiddify_domain_matcher_write(uintptr_t handle, HiddifyBuf *out_buf);
void hiddify_domain_matcher_dump(uintptr_t handle, HiddifyBuf *out_domains_packed, HiddifyBuf *out_suffix_packed);
void hiddify_domain_matcher_mmap(uintptr_t handle, CDomainMmapSlices *out_raw);

void hiddify_adguard_matcher_new(const uint8_t *rules_packed_ptr, size_t rules_packed_len, uintptr_t *out_handle);
int32_t hiddify_adguard_matcher_from_parts(const uint64_t *leaves_ptr, size_t leaves_len, const uint64_t *bm_ptr, size_t bm_len, const uint8_t *labels_ptr, size_t labels_len, uintptr_t *out_handle, HiddifyBuf *out_err);
int32_t hiddify_adguard_matcher_from_mmap(CDomainMmapSlices raw, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_adguard_matcher_free(uintptr_t handle);
uint8_t hiddify_adguard_matcher_match(uintptr_t handle, const uint8_t *dom_ptr, size_t dom_len);
void hiddify_adguard_matcher_write(uintptr_t handle, HiddifyBuf *out_buf);
void hiddify_adguard_matcher_dump(uintptr_t handle, HiddifyBuf *out_rules_packed);
void hiddify_adguard_matcher_mmap(uintptr_t handle, CDomainMmapSlices *out_raw);

int32_t hiddify_ipset_validate(const uint8_t *r4_ptr, size_t r4_count, const uint8_t *r6_ptr, size_t r6_count, HiddifyBuf *out_err);
void hiddify_ipset_prefixes(const uint8_t *r4_ptr, size_t r4_count, const uint8_t *r6_ptr, size_t r6_count, HiddifyBuf *out_packed);

// --- XHTTP padding FFI ---
uint64_t hiddify_xpad_huffman_len(const uint8_t *ptr, size_t len);
void hiddify_xpad_rand_charset(ptrdiff_t n, const uint8_t *charset_ptr, size_t charset_len, uint8_t *out_ok, HiddifyBuf *out_buf);
void hiddify_xpad_generate_tokenish(ptrdiff_t target, HiddifyBuf *out_buf);
void hiddify_xpad_generate(const uint8_t *method_ptr, size_t method_len, ptrdiff_t length, HiddifyBuf *out_buf);
uint8_t hiddify_xpad_is_valid(const uint8_t *val_ptr, size_t val_len, int32_t from, int32_t to, const uint8_t *method_ptr, size_t method_len);

// --- LiveKit protobuf wire FFI ---
void hiddify_livekit_enc_user_pkt(const uint8_t *ptr, size_t len, int32_t kind, HiddifyBuf *out_buf);
void hiddify_livekit_dec_user_pkt(const uint8_t *ptr, size_t len, uint8_t *out_ok, HiddifyBuf *out_buf);
void hiddify_livekit_dec_leave(const uint8_t *ptr, size_t len, int64_t *out_reason, int64_t *out_action);
void hiddify_livekit_dec_participant_info(const uint8_t *ptr, size_t len, HiddifyBuf *out_packed);
void hiddify_livekit_dec_participant_update(const uint8_t *ptr, size_t len, HiddifyBuf *out_packed);
void hiddify_livekit_enc_offer(const uint8_t *type_ptr, size_t type_len, const uint8_t *sdp_ptr, size_t sdp_len, uint32_t id, HiddifyBuf *out_buf);
void hiddify_livekit_enc_answer(const uint8_t *type_ptr, size_t type_len, const uint8_t *sdp_ptr, size_t sdp_len, uint32_t id, HiddifyBuf *out_buf);
void hiddify_livekit_enc_trickle(const uint8_t *cand_ptr, size_t cand_len, int32_t target, uint8_t is_final, HiddifyBuf *out_buf);
void hiddify_livekit_enc_add_track(const uint8_t *cid_ptr, size_t cid_len, const uint8_t *name_ptr, size_t name_len, int32_t track_type, int32_t source, uint32_t width, uint32_t height, HiddifyBuf *out_buf);
void hiddify_livekit_enc_leave(HiddifyBuf *out_buf);
void hiddify_livekit_enc_ping(int64_t ts, HiddifyBuf *out_buf);
int32_t hiddify_livekit_dec_signal_resp(const uint8_t *ptr, size_t len, HiddifyBuf *out_packed, HiddifyBuf *out_err);

// --- Soar DNS tunnel FFI (return codes: 1=short 2=dns 3=frame 4=auth 5=badsig 6=crypto 7..10=zone) ---
typedef struct {
    uint16_t txn;
    uint8_t rd;
    size_t question_end;
    uint16_t qtype;
    size_t edns;
    uint8_t has_opt;
    uint8_t in_zone;
    uint8_t apex;
    uint8_t has_payload;
    HiddifyBuf payload;
} CSoarParsedQuery;

typedef struct {
    uint16_t txn;
    uint8_t tc;
    uint8_t rcode;
    size_t question_end;
    uint8_t has_txt;
    HiddifyBuf txt;
} CSoarParsedAnswer;

typedef struct {
    uint8_t is_padding_end;
    uint8_t typ;
    uint64_t id;
    uint64_t off;
    size_t data_offset;
    size_t data_len;
    uint8_t fin;
    uint64_t val;
    size_t consumed;
    HiddifyBuf ranges_packed;
    HiddifyBuf lost_packed;
} CSoarFrameStep;

size_t hiddify_soar_varint_len(uint64_t v);
size_t hiddify_soar_append_varint(uint64_t v, uint8_t *out8);
int32_t hiddify_soar_read_varint(const uint8_t *ptr, size_t len, uint64_t *out_val, size_t *out_used);
void hiddify_soar_b32_append(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_soar_b32_decode(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_soar_parse_zone(const uint8_t *ptr, size_t len, HiddifyBuf *out_wire, HiddifyBuf *out_text);
ptrdiff_t hiddify_soar_zone_max_payload(size_t zone_text_len, ptrdiff_t name_len);
void hiddify_soar_append_query(uint16_t txn, const uint8_t *payload_ptr, size_t payload_len, const uint8_t *zwire_ptr, size_t zwire_len, uint16_t qtype, uint16_t edns, HiddifyBuf *out_buf);
int32_t hiddify_soar_parse_query(const uint8_t *msg_ptr, size_t msg_len, const uint8_t *zwire_ptr, size_t zwire_len, CSoarParsedQuery *out_res);
int64_t hiddify_soar_capacity(size_t question_len, uint16_t qtype, uint8_t has_opt, int64_t limit);
void hiddify_soar_append_answer(uint16_t txn, uint8_t rd, uint16_t qtype, uint8_t has_opt, const uint8_t *q_ptr, size_t q_len, uint8_t rcode, uint8_t has_payload, const uint8_t *payload_ptr, size_t payload_len, HiddifyBuf *out_buf);
void hiddify_soar_append_no_data(uint16_t txn, uint8_t rd, uint16_t qtype, uint8_t apex, uint8_t has_opt, const uint8_t *q_ptr, size_t q_len, const uint8_t *zwire_ptr, size_t zwire_len, HiddifyBuf *out_buf);
int32_t hiddify_soar_parse_answer(const uint8_t *msg_ptr, size_t msg_len, CSoarParsedAnswer *out_res);
int32_t hiddify_soar_skip_name(const uint8_t *msg_ptr, size_t msg_len, size_t offset, size_t *out_next);
void hiddify_soar_cipher_nonce(const uint8_t *iv12_ptr, uint64_t pn, uint8_t *out_nonce12);
void hiddify_soar_cipher_seal(const uint8_t *key32_ptr, const uint8_t *iv12_ptr, const uint8_t *ad_ptr, size_t ad_len, const uint8_t *plain_ptr, size_t plain_len, uint64_t pn, HiddifyBuf *out_buf);
int32_t hiddify_soar_cipher_open(const uint8_t *key32_ptr, const uint8_t *iv12_ptr, const uint8_t *ad_ptr, size_t ad_len, const uint8_t *sealed_ptr, size_t sealed_len, uint64_t pn, HiddifyBuf *out_buf);
int32_t hiddify_soar_cipher_mask(const uint8_t *hp32_ptr, const uint8_t *sample_ptr, size_t sample_len, uint8_t *out_mask2);
void hiddify_soar_cipher_seal_up(const uint8_t *key32_ptr, const uint8_t *iv12_ptr, const uint8_t *hp32_ptr, uint16_t sid, uint64_t pn, const uint8_t *plain_ptr, size_t plain_len, HiddifyBuf *out_buf);
void hiddify_soar_cipher_seal_down(const uint8_t *key32_ptr, const uint8_t *iv12_ptr, const uint8_t *hp32_ptr, uint64_t pn, uint64_t up_pn, const uint8_t *plain_ptr, size_t plain_len, HiddifyBuf *out_buf);
int32_t hiddify_soar_session_ciphers(const uint8_t *ee_ptr, size_t ee_len, const uint8_t *tr_ptr, size_t tr_len, uint8_t *out_up76, uint8_t *out_down76);
void hiddify_soar_unknown_session_msg(const uint8_t *q_ptr, size_t q_len, HiddifyBuf *out_buf);
void hiddify_soar_transcript(const uint8_t *ceph_ptr, size_t ceph_len, const uint8_t *seph_ptr, size_t seph_len, uint16_t sid, HiddifyBuf *out_buf);
int32_t hiddify_soar_server_hello(const uint8_t *ed_priv_ptr, size_t ed_priv_len, const uint8_t *ceph_ptr, size_t ceph_len, uint16_t sid, HiddifyBuf *out_reply, uint8_t *out_up76, uint8_t *out_down76);
int32_t hiddify_soar_server_hello_with(const uint8_t *ed_priv_ptr, size_t ed_priv_len, const uint8_t *seph_priv32_ptr, const uint8_t *ceph_ptr, size_t ceph_len, uint16_t sid, HiddifyBuf *out_reply, uint8_t *out_up76, uint8_t *out_down76);
int32_t hiddify_soar_client_finish(const uint8_t *ed_pub_ptr, size_t ed_pub_len, const uint8_t *ceph_priv32_ptr, const uint8_t *reply_ptr, size_t reply_len, uint16_t *out_sid, uint8_t *out_up76, uint8_t *out_down76);
int32_t hiddify_soar_parse_one_frame(const uint8_t *ptr, size_t len, CSoarFrameStep *out_step);
void hiddify_soar_append_ack(const uint64_t *spans_ptr, size_t span_count, HiddifyBuf *out_buf);
void hiddify_soar_append_lost(const uint64_t *pns_ptr, size_t count, HiddifyBuf *out_buf);
size_t hiddify_soar_stream_header_len(uint64_t id, uint64_t off, size_t n);
void hiddify_soar_append_stream(uint64_t id, uint64_t off, const uint8_t *data_ptr, size_t data_len, uint8_t fin, uint8_t last, HiddifyBuf *out_buf);

// --- MasterDnsVPN wire pipeline FFI (return codes map to MdError) ---
typedef struct {
    uint8_t session_id;
    uint8_t packet_type;
    uint8_t session_cookie;
    uint16_t stream_id;
    uint16_t sequence_num;
    uint8_t fragment_id;
    uint8_t total_fragments;
    uint8_t compression_type;
} CMdVpnBuildArgs;

typedef struct {
    uint8_t session_id;
    uint8_t packet_type;
    uint8_t session_cookie;
    uint8_t has_stream_id;
    uint16_t stream_id;
    uint8_t has_sequence_num;
    uint16_t sequence_num;
    uint8_t has_fragment_info;
    uint8_t fragment_id;
    uint8_t total_fragments;
    uint8_t has_compression_type;
    uint8_t compression_type;
    size_t header_length;
    HiddifyBuf payload;
} CMdVpnPacket;

size_t hiddify_md_b36_enc_len(size_t n);
void hiddify_md_b36_encode(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_md_b36_decode(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
size_t hiddify_md_b32_enc_len(size_t n);
void hiddify_md_b32_encode(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_md_b32_decode(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf, size_t *out_offset);
size_t hiddify_md_b64_enc_len(size_t n);
void hiddify_md_b64_encode(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_md_b64_decode(const uint8_t *ptr, size_t len, HiddifyBuf *out_buf, size_t *out_offset);
int32_t hiddify_md_codec_new(int32_t method, const uint8_t *key_ptr, size_t key_len, uintptr_t *out_handle);
void hiddify_md_codec_free(uintptr_t handle);
int32_t hiddify_md_codec_method(uintptr_t handle);
int32_t hiddify_md_codec_encrypt(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_md_codec_decrypt(uintptr_t handle, const uint8_t *ptr, size_t len, uint8_t *out_is_nil, HiddifyBuf *out_buf);
int32_t hiddify_md_codec_encrypt_encode(uintptr_t handle, const uint8_t *ptr, size_t len, HiddifyBuf *out_buf);
int32_t hiddify_md_codec_decode_decrypt(uintptr_t handle, const uint8_t *ptr, size_t len, uint8_t *out_is_nil, HiddifyBuf *out_buf);
void hiddify_md_compress_payload(const uint8_t *ptr, size_t len, uint8_t comp_type, ptrdiff_t min_size, uint8_t *out_used, HiddifyBuf *out_buf);
void hiddify_md_decompress_payload(const uint8_t *ptr, size_t len, uint8_t comp_type, uint8_t *out_ok, HiddifyBuf *out_buf);
int32_t hiddify_md_compress_raw(const uint8_t *ptr, size_t len, uint8_t comp_type, HiddifyBuf *out_buf);
int32_t hiddify_md_decompress_raw(const uint8_t *ptr, size_t len, uint8_t comp_type, HiddifyBuf *out_buf);
uint8_t hiddify_md_vpn_flags(uint8_t pkt_type);
uint8_t hiddify_md_vpn_check_byte(const uint8_t *hdr_ptr, size_t hdr_len);
size_t hiddify_md_vpn_header_size(uint8_t pkt_type);
uint8_t hiddify_md_vpn_is_packable(uint8_t pkt_type, size_t payload_len);
int32_t hiddify_md_vpn_parse(const uint8_t *ptr, size_t len, size_t offset, uint8_t inflate, CMdVpnPacket *out_pkt);
int32_t hiddify_md_vpn_build(CMdVpnBuildArgs args, const uint8_t *payload_ptr, size_t payload_len, uint8_t auto_comp, ptrdiff_t min_size, HiddifyBuf *out_buf);
int32_t hiddify_md_dns_parse_lite(const uint8_t *ptr, size_t len, uint8_t mode, HiddifyBuf *out_packed);
int32_t hiddify_md_dns_parse_full(const uint8_t *ptr, size_t len, HiddifyBuf *out_packed);
int32_t hiddify_md_dns_build_rcode_resp(const uint8_t *req_ptr, size_t req_len, uint8_t rcode, HiddifyBuf *out_buf);
int32_t hiddify_md_dns_build_lite_resp(const uint8_t *req_ptr, size_t req_len, uint16_t hdr_id, uint16_t hdr_flags, uint8_t hdr_qr, uint8_t hdr_opcode, uint16_t qd, uint16_t an, uint16_t ns, uint16_t ar, ptrdiff_t q_end, uint8_t rcode, uint8_t authoritative, HiddifyBuf *out_buf);
int32_t hiddify_md_dns_encode_name(const uint8_t *name_ptr, size_t name_len, HiddifyBuf *out_buf);
uint8_t hiddify_md_dns_first_question_name(const uint8_t *pkt_ptr, size_t pkt_len, HiddifyBuf *out_raw, HiddifyBuf *out_parsed);
size_t hiddify_md_dns_max_qname_chars(const uint8_t *dom_ptr, size_t dom_len);
int32_t hiddify_md_dns_build_txt_question(const uint8_t *name_ptr, size_t name_len, uint16_t qtype, uint16_t edns, HiddifyBuf *out_buf);
int32_t hiddify_md_dns_build_tunnel_question_prepared(const uint8_t *norm_ptr, size_t norm_len, const uint8_t *qname_ptr, size_t qname_len, const uint8_t *frame_ptr, size_t frame_len, uint16_t qtype, uint16_t edns, HiddifyBuf *out_buf);
int32_t hiddify_md_dns_build_txt_response(const uint8_t *q_ptr, size_t q_len, const uint8_t *name_bytes_ptr, size_t name_bytes_len, const uint8_t *payloads_packed_ptr, size_t payloads_packed_len, HiddifyBuf *out_buf);
int32_t hiddify_md_dns_build_txt_chunks(const uint8_t *raw_frame_ptr, size_t raw_frame_len, uint8_t base_encode, HiddifyBuf *out_packed);
int32_t hiddify_md_dns_extract_vpn_response(const uint8_t *pkt_ptr, size_t pkt_len, uint8_t base_encoded, CMdVpnPacket *out_pkt, size_t *out_offset);

#ifdef __cplusplus
}
#endif

#endif // HIDDIFY_RS_H
