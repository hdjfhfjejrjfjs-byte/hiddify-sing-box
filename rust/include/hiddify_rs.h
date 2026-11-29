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

// --- Pattern (RegexSet & Aho-Corasick Keyword) FFI ---
int32_t hiddify_pattern_regex_new(const uint8_t *packed_ptr, size_t packed_len, uintptr_t *out_handle, size_t *out_bad_idx, HiddifyBuf *out_err);
void hiddify_pattern_regex_free(uintptr_t handle);
uint8_t hiddify_pattern_regex_match(uintptr_t handle, const uint8_t *text_ptr, size_t text_len, uint8_t to_lower);
uint8_t hiddify_pattern_regex_match_any(uintptr_t handle, const uint8_t *packed_ptr, size_t packed_len);
uintptr_t hiddify_pattern_keyword_new(const uint8_t *packed_ptr, size_t packed_len);
void hiddify_pattern_keyword_free(uintptr_t handle);
uint8_t hiddify_pattern_keyword_match_lower(uintptr_t handle, const uint8_t *text_ptr, size_t text_len);

// --- Soar Session & Stream State Machine FFI ---
typedef uint8_t (*CSoarAcceptCb)(uintptr_t ctx);

typedef struct {
    size_t streams;
    size_t sent;
    size_t ctrl_q;
    size_t lost_q;
    size_t to_ack;
    uint64_t largest_recv;
    uint8_t have_recv;
    uint8_t rx_data;
    uint8_t closed;
    uint64_t next_pn;
} CSoarSessionStats;

typedef struct {
    uint64_t pn;
    uint8_t data;
    uint8_t has_pkt;
    size_t stream_count;
    HiddifyBuf bytes;
} CSoarBuildOut;

typedef struct {
    uint8_t status;
    uint8_t err_kind;
    uint8_t grant;
    uint8_t wake_read;
    HiddifyBuf data;
    HiddifyBuf events;
} CSoarReadOut;

typedef struct {
    size_t written;
    uint8_t status;
    uint8_t err_kind;
    uint8_t wake_write;
} CSoarWriteOut;

uint64_t hiddify_soar_decode_pn(uint64_t largest, uint8_t have, uint16_t trunc);
uintptr_t hiddify_soar_sess_new(uint8_t client, uint64_t stream_window, size_t send_buffer, size_t max_streams);
void hiddify_soar_sess_free(uintptr_t handle);
void hiddify_soar_sess_stats(uintptr_t handle, CSoarSessionStats *out);
void hiddify_soar_sess_set_rx_data(uintptr_t handle, uint8_t v);
uint64_t hiddify_soar_sess_alloc_pn(uintptr_t handle);
uint8_t hiddify_soar_sess_has_sent(uintptr_t handle, uint64_t pn);
int32_t hiddify_soar_sess_open_stream(uintptr_t handle, uint64_t *out_id, uint8_t *out_err_kind, HiddifyBuf *out_events);
uint8_t hiddify_soar_sess_peer_stream(uintptr_t handle, uint64_t id, uintptr_t cb_ctx, CSoarAcceptCb accept_cb, HiddifyBuf *out_events);
void hiddify_soar_sess_queue_ctrl(uintptr_t handle, uint8_t typ, uint64_t id, uint64_t val, HiddifyBuf *out_events);
void hiddify_soar_sess_push_ctrl_raw(uintptr_t handle, uint8_t typ, uint64_t id, uint64_t val);
void hiddify_soar_sess_close(uintptr_t handle, uint8_t err_kind, uint64_t code, HiddifyBuf *out_events);
int32_t hiddify_soar_sess_receive(uintptr_t handle, uint64_t pn, const uint8_t *frames_ptr, size_t frames_len, int64_t now_ns, uintptr_t cb_ctx, CSoarAcceptCb accept_cb, uint8_t *out_fresh, HiddifyBuf *out_events, HiddifyBuf *out_err);
void hiddify_soar_sess_build(uintptr_t handle, const uint8_t *prefix_ptr, size_t prefix_len, size_t budget, int64_t now_ns, uint64_t reply_to, CSoarBuildOut *out);
void hiddify_soar_sess_acked(uintptr_t handle, uint64_t pn, HiddifyBuf *out_events);
void hiddify_soar_sess_declare_lost(uintptr_t handle, uint64_t pn, uint8_t push_lost, HiddifyBuf *out_events);
size_t hiddify_soar_sess_declare_lost_before(uintptr_t handle, int64_t now_ns, int64_t timeout_ns, HiddifyBuf *out_events);
uint8_t hiddify_soar_sess_requeue(uintptr_t handle, uint64_t pn);
uint8_t hiddify_soar_sess_has_data(uintptr_t handle);
uint8_t hiddify_soar_sess_data_in_flight(uintptr_t handle);
size_t hiddify_soar_sess_pending_bytes(uintptr_t handle);
void hiddify_soar_sess_maybe_remove(uintptr_t handle, uint64_t id, HiddifyBuf *out_events);
void hiddify_soar_stream_append_initial(uintptr_t handle, uint64_t id, const uint8_t *ptr, size_t len);
void hiddify_soar_stream_read(uintptr_t handle, uint64_t id, size_t max_len, CSoarReadOut *out);
void hiddify_soar_stream_write(uintptr_t handle, uint64_t id, const uint8_t *ptr, size_t len, CSoarWriteOut *out);
void hiddify_soar_stream_close_write(uintptr_t handle, uint64_t id);
void hiddify_soar_stream_close(uintptr_t handle, uint64_t id, HiddifyBuf *out_events);
void hiddify_soar_stream_set_serving(uintptr_t handle, uint64_t id, uint8_t serving);
void hiddify_soar_stream_abort(uintptr_t handle, uint64_t id, uint8_t err_kind, HiddifyBuf *out_events);
uint8_t hiddify_soar_stream_is_gone(uintptr_t handle, uint64_t id);
void hiddify_soar_stream_on_acked(uintptr_t handle, uint64_t id, uint64_t lo, uint64_t hi, uint8_t fin, HiddifyBuf *out_events);
void hiddify_soar_stream_on_lost(uintptr_t handle, uint64_t id, uint64_t lo, uint64_t hi, uint8_t fin);
uint8_t hiddify_soar_stream_done_sending(uintptr_t handle, uint64_t id);
uint8_t hiddify_soar_stream_wants_send(uintptr_t handle, uint64_t id);
void hiddify_soar_stream_set_flags(uintptr_t handle, uint64_t id, int8_t set_sfin, int8_t set_sfin_acked, int8_t set_rfin, int8_t set_rclosed, int8_t set_saborted, uint64_t set_rmax);
int32_t hiddify_soar_stream_on_data(uintptr_t handle, uint64_t id, uint64_t off, const uint8_t *ptr, size_t len, uint8_t fin, HiddifyBuf *out_events, HiddifyBuf *out_err);
uint8_t hiddify_soar_stream_debug(uintptr_t handle, uint64_t id, uint8_t *out_rfin, uint8_t *out_reset, size_t *out_ooo_bytes, size_t *out_ooo_pieces, size_t *out_rgot_len, HiddifyBuf *out_rbuf);
void hiddify_soar_ranges_add(const uint64_t *spans_ptr, size_t span_count, uint64_t lo, uint64_t hi, HiddifyBuf *out_buf);
void hiddify_soar_ranges_remove(const uint64_t *spans_ptr, size_t span_count, uint64_t lo, uint64_t hi, HiddifyBuf *out_buf);
uint8_t hiddify_soar_ranges_contains(const uint64_t *spans_ptr, size_t span_count, uint64_t v);
uint64_t hiddify_soar_ranges_covered_from(const uint64_t *spans_ptr, size_t span_count, uint64_t v);

// --- MasterDnsVPN ARQ Core State Machine FFI ---
typedef struct {
    size_t window_size;
    size_t receive_window_size;
    size_t limit;
    int64_t rto_ns;
    int64_t max_rto_ns;
    int64_t data_packet_ttl_ns;
    int32_t max_data_retries;
    uint8_t enable_control_reliability;
    int64_t control_rto_ns;
    int64_t control_max_rto_ns;
    int32_t control_max_retries;
    int64_t control_packet_ttl_ns;
    int32_t data_nack_max_gap;
    int64_t data_nack_initial_delay_ns;
    int64_t data_nack_repeat_interval_ns;
    uint8_t setup_control_syn_type;
    uint8_t setup_control_socks5_type;
} CMdArqConfig;

typedef struct {
    int64_t srtt_ns;
    int64_t rttvar_ns;
    int64_t current_base_ns;
    uint8_t initialized;
} CMdArqRtoState;

typedef struct {
    int64_t created_at_ns;
    int64_t last_sent_at_ns;
    uint8_t dispatched;
    int64_t last_nack_sent_at_ns;
    int32_t retries;
    int64_t current_rto_ns;
    uint8_t sample_eligible;
    uint8_t compression_type;
    int64_t ttl_ns;
} CMdArqDebugDataItem;

typedef struct {
    uint8_t packet_type;
    uint16_t seq_num;
    uint8_t frag_id;
    uint8_t total_frags;
    uint8_t ack_type;
    int32_t priority;
    int64_t created_at_ns;
    int64_t last_sent_at_ns;
    uint8_t dispatched;
    int32_t retries;
    int64_t current_rto_ns;
    uint8_t sample_eligible;
    int64_t ttl_ns;
} CMdArqDebugCtrlItem;

uintptr_t hiddify_md_arq_new(CMdArqConfig cfg);
void hiddify_md_arq_free(uintptr_t handle);
void hiddify_md_arq_counts(uintptr_t handle, size_t *out_snd_len, size_t *out_rcv_len, size_t *out_ctrl_len, size_t *out_nack_sent_len, uint16_t *out_snd_nxt, uint16_t *out_rcv_nxt);
void hiddify_md_arq_set_snd_nxt(uintptr_t handle, uint16_t sn);
void hiddify_md_arq_set_windows(uintptr_t handle, size_t window_size, size_t receive_window_size);
uint8_t hiddify_md_arq_has_snd(uintptr_t handle, uint16_t sn);
uint8_t hiddify_md_arq_has_rcv(uintptr_t handle, uint16_t sn);
void hiddify_md_arq_rto_info(uintptr_t handle, uint8_t is_control, CMdArqRtoState *out_state, int64_t *out_base_ns);
void hiddify_md_arq_note_rto_sample(uintptr_t handle, uint8_t is_control, int64_t sample_ns);
void hiddify_md_arq_note_tx_dequeued(uintptr_t handle, uint8_t is_data, uint8_t packet_type, uint16_t sn, uint8_t frag_id, int64_t now_ns);
void hiddify_md_arq_snd_insert_next(uintptr_t handle, const uint8_t *data_ptr, size_t data_len, uint8_t compression_type, int64_t ttl_ns, int64_t now_ns, uint16_t *out_sn, int64_t *out_rto_ns);
void hiddify_md_arq_snd_mark_enqueue_failed(uintptr_t handle, uint16_t sn, int64_t now_ns);
uint8_t hiddify_md_arq_snd_ack(uintptr_t handle, uint16_t sn, int64_t now_ns, uint8_t *out_window_below, uint8_t *out_sample_eligible, int64_t *out_sample_ns);
uint8_t hiddify_md_arq_snd_nack_prepare(uintptr_t handle, uint16_t sn, int64_t now_ns, int64_t *out_prev_ns, uint8_t *out_comp, int64_t *out_ttl_ns, HiddifyBuf *out_data);
void hiddify_md_arq_snd_nack_finish(uintptr_t handle, uint16_t sn, uint8_t ok, int64_t expected_now_ns, int64_t prev_ns);
void hiddify_md_arq_retransmit_priority_kinds(uintptr_t handle, const uint16_t *sns_ptr, size_t count, uint8_t *out_kinds);
int32_t hiddify_md_arq_scan_data_rtx(uintptr_t handle, int64_t now_ns, uint8_t draining, HiddifyBuf *out_packed);
void hiddify_md_arq_mark_data_rtx(uintptr_t handle, uint16_t sn, int64_t now_ns, uint8_t draining);
uint8_t hiddify_md_arq_rcv_insert(uintptr_t handle, uint16_t sn, const uint8_t *data_ptr, size_t data_len);
uint8_t hiddify_md_arq_rcv_has_ready(uintptr_t handle);
size_t hiddify_md_arq_rcv_contiguous_ready(uintptr_t handle);
void hiddify_md_arq_rcv_drain_contiguous(uintptr_t handle, size_t *out_chunks, HiddifyBuf *out_data);
void hiddify_md_arq_nack_on_receive(uintptr_t handle, uint16_t sn, int64_t now_ns, HiddifyBuf *out_sns);
void hiddify_md_arq_nack_gap_recovery(uintptr_t handle, int64_t now_ns, HiddifyBuf *out_sns);
void hiddify_md_arq_nack_note_sent(uintptr_t handle, uint16_t sn, int64_t now_ns);
void hiddify_md_arq_nack_clear_sn(uintptr_t handle, uint16_t sn);
uint8_t hiddify_md_arq_ctrl_has_key(uintptr_t handle, uint8_t packet_type, uint16_t seq_num, uint8_t frag_id);
uint8_t hiddify_md_arq_ctrl_insert(uintptr_t handle, uint8_t packet_type, uint16_t seq_num, uint8_t frag_id, uint8_t total_frags, uint8_t ack_type, int32_t priority, int64_t ttl_ns, const uint8_t *payload_ptr, size_t payload_len, int64_t now_ns, uint8_t enqueue_ok);
void hiddify_md_arq_ctrl_clear_key(uintptr_t handle, uint8_t packet_type, uint16_t seq_num, uint8_t frag_id);
uint8_t hiddify_md_arq_ctrl_ack(uintptr_t handle, uint8_t origin_ptype, uint16_t seq_num, uint8_t frag_id, uint8_t is_close_stream, int64_t now_ns, uint8_t *out_sample_eligible, int64_t *out_sample_ns);
int32_t hiddify_md_arq_scan_ctrl_rtx(uintptr_t handle, int64_t now_ns, uint8_t *out_expired_ptype, HiddifyBuf *out_packed);
void hiddify_md_arq_mark_ctrl_rtx(uintptr_t handle, uint32_t key, int64_t now_ns);
void hiddify_md_arq_clear_all(uintptr_t handle, uint8_t clear_control);
void hiddify_md_arq_clear_outbound(uintptr_t handle, uint8_t clear_control, HiddifyBuf *out_snd_keys, HiddifyBuf *out_nack_keys);
void hiddify_md_arq_clear_snd_only(uintptr_t handle, HiddifyBuf *out_snd_keys);
void hiddify_md_arq_clear_rcv_only(uintptr_t handle);
void hiddify_md_arq_debug_put_snd(uintptr_t handle, uint16_t sn, CMdArqDebugDataItem item, const uint8_t *data_ptr, size_t data_len);
uint8_t hiddify_md_arq_debug_get_snd(uintptr_t handle, uint16_t sn, CMdArqDebugDataItem *out_item);
void hiddify_md_arq_debug_put_rcv(uintptr_t handle, uint16_t sn, const uint8_t *data_ptr, size_t data_len);
void hiddify_md_arq_debug_put_ctrl(uintptr_t handle, uint32_t key, CMdArqDebugCtrlItem item, const uint8_t *payload_ptr, size_t payload_len);
uint8_t hiddify_md_arq_debug_get_ctrl(uintptr_t handle, uint32_t key, CMdArqDebugCtrlItem *out_item);

// --- WireGuard / AmneziaWG Shared Core FFI ---
int32_t hiddify_wg_obf_parse(const uint8_t *spec_ptr, size_t spec_len, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_wg_obf_free(uintptr_t handle);
size_t hiddify_wg_obf_len(uintptr_t handle, size_t src_len);
size_t hiddify_wg_obf_deobf_len(uintptr_t handle, size_t src_len);
void hiddify_wg_obf_obfuscate(uintptr_t handle, uint8_t *dst_ptr, size_t dst_len, const uint8_t *src_ptr, size_t src_len, uint32_t now_unix);
uint8_t hiddify_wg_obf_deobfuscate(uintptr_t handle, uint8_t *dst_ptr, size_t dst_len, const uint8_t *src_ptr, size_t src_len);

uintptr_t hiddify_wg_cookie_checker_new(void);
void hiddify_wg_cookie_checker_free(uintptr_t handle);
void hiddify_wg_cookie_checker_init(uintptr_t handle, const uint8_t *pk32);
uint8_t hiddify_wg_cookie_checker_check_mac1(uintptr_t handle, const uint8_t *msg_ptr, size_t msg_len);
uint8_t hiddify_wg_cookie_checker_check_mac2(uintptr_t handle, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *src_ptr, size_t src_len, int64_t now_ns);
int32_t hiddify_wg_cookie_checker_create_reply(uintptr_t handle, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *src_ptr, size_t src_len, int64_t now_ns, uint8_t *out_nonce24, uint8_t *out_cookie32, HiddifyBuf *out_err);

uintptr_t hiddify_wg_cookie_gen_new(void);
void hiddify_wg_cookie_gen_free(uintptr_t handle);
void hiddify_wg_cookie_gen_init(uintptr_t handle, const uint8_t *pk32);
uint8_t hiddify_wg_cookie_gen_consume_reply(uintptr_t handle, const uint8_t *nonce24, const uint8_t *cookie32, int64_t now_ns);
void hiddify_wg_cookie_gen_add_macs(uintptr_t handle, uint8_t *msg_ptr, size_t msg_len, int64_t now_ns);

uintptr_t hiddify_wg_allowedips_new(void);
void hiddify_wg_allowedips_free(uintptr_t handle);
void hiddify_wg_allowedips_insert(uintptr_t handle, const uint8_t *ip_ptr, size_t ip_len, uint8_t cidr, uint64_t peer_id);
void hiddify_wg_allowedips_remove(uintptr_t handle, const uint8_t *ip_ptr, size_t ip_len, uint8_t cidr, uint64_t peer_id);
void hiddify_wg_allowedips_remove_by_peer(uintptr_t handle, uint64_t peer_id);
uint64_t hiddify_wg_allowedips_lookup(uintptr_t handle, const uint8_t *ip_ptr, size_t ip_len);
void hiddify_wg_allowedips_entries_for_peer(uintptr_t handle, uint64_t peer_id, HiddifyBuf *out_buf);
uint8_t hiddify_wg_allowedips_is_empty(uintptr_t handle);

void hiddify_wg_hmac1(const uint8_t *key_ptr, size_t key_len, const uint8_t *in0_ptr, size_t in0_len, uint8_t *out32);
void hiddify_wg_hmac2(const uint8_t *key_ptr, size_t key_len, const uint8_t *in0_ptr, size_t in0_len, const uint8_t *in1_ptr, size_t in1_len, uint8_t *out32);
void hiddify_wg_kdf1(const uint8_t *key_ptr, size_t key_len, const uint8_t *in_ptr, size_t in_len, uint8_t *t0_32);
void hiddify_wg_kdf2(const uint8_t *key_ptr, size_t key_len, const uint8_t *in_ptr, size_t in_len, uint8_t *t0_32, uint8_t *t1_32);
void hiddify_wg_kdf3(const uint8_t *key_ptr, size_t key_len, const uint8_t *in_ptr, size_t in_len, uint8_t *t0_32, uint8_t *t1_32, uint8_t *t2_32);
void hiddify_wg_x25519_pubkey(const uint8_t *sk32, uint8_t *out_pk32);
int32_t hiddify_wg_x25519_shared_secret(const uint8_t *sk32, const uint8_t *pk32, uint8_t *out_ss32);

uintptr_t hiddify_wg_replay_new(void);
void hiddify_wg_replay_free(uintptr_t handle);
void hiddify_wg_replay_reset(uintptr_t handle);
uint8_t hiddify_wg_replay_validate(uintptr_t handle, uint64_t counter, uint64_t limit);

void hiddify_wg_tai64n_stamp(int64_t unix_secs, uint32_t nanos, uint8_t *out12);
uint8_t hiddify_wg_tai64n_after(const uint8_t *t1, const uint8_t *t2);

void hiddify_wg_noise_initial_keys(uint8_t *out_ck32, uint8_t *out_hash32);
void hiddify_wg_noise_mix_hash(const uint8_t *h32, const uint8_t *data_ptr, size_t data_len, uint8_t *out32);
int32_t hiddify_wg_noise_create_initiation(const uint8_t *local_pub32, const uint8_t *remote_pub32, const uint8_t *precomputed_ss32, int64_t now_secs, uint32_t now_nanos, uint8_t *out_eph_priv32, uint8_t *out_eph_pub32, uint8_t *out_enc_static48, uint8_t *out_enc_ts28, uint8_t *out_ck32, uint8_t *out_hash32, HiddifyBuf *out_err);
int32_t hiddify_wg_noise_consume_init_stage1(const uint8_t *local_priv32, const uint8_t *local_pub32, const uint8_t *eph_pub32, const uint8_t *enc_static48, uint8_t *out_peer_pk32, uint8_t *out_ck32, uint8_t *out_hash32);
int32_t hiddify_wg_noise_consume_init_stage2(const uint8_t *ck32, const uint8_t *hash32, const uint8_t *precomputed_ss32, const uint8_t *enc_ts28, uint8_t *out_ts12, uint8_t *out_ck32, uint8_t *out_hash32);
int32_t hiddify_wg_noise_create_response(const uint8_t *ck32, const uint8_t *hash32, const uint8_t *remote_eph32, const uint8_t *remote_static32, const uint8_t *psk32, uint8_t *out_eph_priv32, uint8_t *out_eph_pub32, uint8_t *out_enc_empty16, uint8_t *out_ck32, uint8_t *out_hash32, HiddifyBuf *out_err);
int32_t hiddify_wg_noise_consume_response(const uint8_t *ck32, const uint8_t *hash32, const uint8_t *local_eph_priv32, const uint8_t *local_static_priv32, const uint8_t *psk32, const uint8_t *remote_eph32, const uint8_t *enc_empty16, uint8_t *out_ck32, uint8_t *out_hash32);
void hiddify_wg_noise_derive_keys(const uint8_t *ck32, uint8_t is_initiator, uint8_t *out_send32, uint8_t *out_recv32);

uintptr_t hiddify_wg_aead_new(const uint8_t *key32);
void hiddify_wg_aead_free(uintptr_t handle);
ptrdiff_t hiddify_wg_aead_seal(uintptr_t handle, const uint8_t *nonce12, const uint8_t *aad_ptr, size_t aad_len, uint8_t *buf_ptr, size_t buf_cap, size_t plain_len);
ptrdiff_t hiddify_wg_aead_open(uintptr_t handle, const uint8_t *nonce12, const uint8_t *aad_ptr, size_t aad_len, uint8_t *buf_ptr, size_t ct_len);

int32_t hiddify_wg_awg_parse_magic(const uint8_t *spec_ptr, size_t spec_len, uint32_t *out_min, uint32_t *out_max, HiddifyBuf *out_err);
int32_t hiddify_wg_awg_tag_parse(const uint8_t *spec_ptr, size_t spec_len, uintptr_t *out_handle, size_t *out_packet_size, HiddifyBuf *out_err);
void hiddify_wg_awg_tag_free(uintptr_t handle);
void hiddify_wg_awg_tag_generate(uintptr_t handle, uint64_t counter, int64_t now_unix, uint32_t *out_wait_ms, HiddifyBuf *out_buf);
void hiddify_wg_awg_random_junk(size_t count, size_t min_size, size_t max_size, HiddifyBuf *out_packed);
void hiddify_wg_awg_random_bytes(size_t size, HiddifyBuf *out_buf);

typedef struct {
    uintptr_t aead_handle;
    uint32_t msg_type;
    uint32_t remote_index;
    uint64_t nonce;
    size_t padding_size;
    size_t mtu;
    const uint8_t *src_ptr;
    size_t src_len;
    uint8_t *dst_ptr;
    size_t dst_cap;
    ptrdiff_t out_len;
} HiddifyWgEncryptItem;

typedef struct {
    uintptr_t aead_handle;
    uint8_t *pkt_ptr;
    size_t pkt_len;
    uint64_t out_counter;
    ptrdiff_t out_len;
} HiddifyWgDecryptItem;

void hiddify_wg_batch_encrypt(HiddifyWgEncryptItem *items, size_t count);
void hiddify_wg_batch_decrypt(HiddifyWgDecryptItem *items, size_t count);

uintptr_t hiddify_wg_ratelimiter_new(void);
void hiddify_wg_ratelimiter_free(uintptr_t handle);
void hiddify_wg_ratelimiter_reset(uintptr_t handle);
uint8_t hiddify_wg_ratelimiter_allow(uintptr_t handle, const uint8_t *ip_ptr, size_t ip_len, int64_t now_ns, uint8_t *out_first);
uint8_t hiddify_wg_ratelimiter_cleanup(uintptr_t handle, int64_t now_ns);

// --- VMess Crypto, Chunk Codecs, KDF & XUDP FFI ---
void hiddify_vmess_kdf(const uint8_t *key_ptr, size_t key_len, const uint8_t *salt_ptr, size_t salt_len, const uint8_t *path_packed_ptr, size_t path_packed_len, uint8_t *out32);
void hiddify_vmess_key(const uint8_t *user16, uint8_t *out16);
void hiddify_vmess_alter_id(const uint8_t *user16, uint8_t *out16);
void hiddify_vmess_auth_id(const uint8_t *key16, int64_t unix_ts, uint8_t *out16);
void hiddify_vmess_chacha20_key(const uint8_t *in_ptr, size_t in_len, uint8_t *out32);
uint32_t hiddify_vmess_fnv1a_32(const uint8_t *ptr, size_t len);

int32_t hiddify_vmess_aead_new(uint8_t kind, const uint8_t *key_ptr, size_t key_len, const uint8_t *nonce_ptr, size_t nonce_len, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_vmess_aead_free(uintptr_t handle);
int32_t hiddify_vmess_aead_seal(uintptr_t handle, uint8_t *buf_ptr, size_t buf_cap, size_t plain_len);
int32_t hiddify_vmess_aead_open(uintptr_t handle, uint8_t *buf_ptr, size_t total_len);

int32_t hiddify_vmess_aead_len_new(uint8_t kind, const uint8_t *req_key_ptr, size_t req_key_len, const uint8_t *req_nonce_ptr, size_t req_nonce_len, uint8_t use_padding, const uint8_t *pad_nonce_ptr, size_t pad_nonce_len, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_vmess_aead_len_free(uintptr_t handle);
int32_t hiddify_vmess_aead_len_encode(uintptr_t handle, uint16_t buf_len, uint8_t *out18, uint16_t *out_padding);
int32_t hiddify_vmess_aead_len_decode(uintptr_t handle, const uint8_t *in18, int32_t *out_data_len, size_t *out_padding, uint16_t *out_raw_len);

uintptr_t hiddify_vmess_stream_len_new(uint8_t use_masking, uint8_t use_padding, const uint8_t *nonce_ptr, size_t nonce_len);
void hiddify_vmess_stream_len_free(uintptr_t handle);
void hiddify_vmess_stream_len_encode(uintptr_t handle, uint16_t buf_len, uint16_t *out_wire_len, uint16_t *out_padding);
void hiddify_vmess_stream_len_decode(uintptr_t handle, uint16_t wire_len, int32_t *out_data_len, size_t *out_padding, uint16_t *out_unmasked_len);

int32_t hiddify_vmess_cfb_new(const uint8_t *key_ptr, size_t key_len, const uint8_t *iv_ptr, size_t iv_len, uint8_t decrypt, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_vmess_cfb_free(uintptr_t handle);
void hiddify_vmess_cfb_xor(uintptr_t handle, uint8_t *data_ptr, size_t data_len);

int32_t hiddify_vmess_xudp_encode_header(uint8_t is_new, uint8_t addr_type, const uint8_t *addr_ptr, size_t addr_len, uint16_t port, uint16_t data_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_vmess_xudp_parse_keep_tail(const uint8_t *buf_ptr, size_t buf_len, uint8_t *out_addr_type, uint16_t *out_port, uint16_t *out_payload_len, HiddifyBuf *out_addr, HiddifyBuf *out_err);

// --- OpenVPN Crypto, LZO, Fragmentation, Replay, Key Method & Packet Codec FFI ---
typedef struct {
    uint8_t opcode;
    uint8_t key_id;
    uint8_t peer_id[3];
    uint8_t local_session_id[8];
    uint8_t remote_session_id[8];
    uint32_t packet_id;
    size_t payload_offset;
    size_t payload_len;
    HiddifyBuf ack_ids;
} COvpnParsedPacket;

typedef struct {
    HiddifyBuf pre_master;
    uint8_t random1[32];
    uint8_t random2[32];
    HiddifyBuf options;
    HiddifyBuf username;
    HiddifyBuf password;
    HiddifyBuf peer_info;
} COvpnKm2Parsed;

uintptr_t hiddify_ovpn_replay_new(uint32_t window_size, int64_t time_window_ns);
void hiddify_ovpn_replay_free(uintptr_t handle);
uint8_t hiddify_ovpn_replay_accept(uintptr_t handle, uint32_t packet_id, int64_t now_ns);
uint8_t hiddify_ovpn_replay_accept_long(uintptr_t handle, uint32_t packet_id, uint32_t timestamp, int64_t now_ns);

int32_t hiddify_ovpn_sid_hmac_new(int64_t handwindow, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_ovpn_sid_hmac_free(uintptr_t handle);
void hiddify_ovpn_sid_hmac_derive(uintptr_t handle, const uint8_t *client_sid8, const uint8_t *addr_ptr, size_t addr_len, int64_t now_sec, int64_t offset, uint8_t *out_sid8);
uint8_t hiddify_ovpn_sid_hmac_validate(uintptr_t handle, const uint8_t *client_sid8, const uint8_t *addr_ptr, size_t addr_len, const uint8_t *server_sid8, int64_t now_sec);

void hiddify_ovpn_lzo_compress(const uint8_t *in_ptr, size_t in_len, HiddifyBuf *out_buf);
int32_t hiddify_ovpn_lzo_decompress(const uint8_t *in_ptr, size_t in_len, size_t max_out, HiddifyBuf *out_buf, HiddifyBuf *out_err);

uintptr_t hiddify_ovpn_frag_new(uint32_t initial_seq, int64_t timeout_ns, size_t max_bytes, size_t max_packet_bytes);
void hiddify_ovpn_frag_free(uintptr_t handle);
void hiddify_ovpn_frag_set_limits(uintptr_t handle, int64_t timeout_ns, size_t max_bytes, size_t max_packet_bytes);
int32_t hiddify_ovpn_frag_encode(uintptr_t handle, const uint8_t *payload_ptr, size_t payload_len, int32_t fragment_size, HiddifyBuf *out_packed, HiddifyBuf *out_err);
int32_t hiddify_ovpn_frag_decode(uintptr_t handle, const uint8_t *payload_ptr, size_t payload_len, int64_t now_ns, uint8_t *out_complete, HiddifyBuf *out_buf, HiddifyBuf *out_err);

int32_t hiddify_ovpn_packet_parse(const uint8_t *raw_ptr, size_t raw_len, COvpnParsedPacket *out_pkt, HiddifyBuf *out_err);
int32_t hiddify_ovpn_packet_serialize(uint8_t opcode, uint8_t key_id, const uint8_t *peer_id3, const uint8_t *local_sid8, const uint32_t *ack_ids_ptr, size_t ack_count, const uint8_t *remote_sid8, uint32_t packet_id, const uint8_t *payload_ptr, size_t payload_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);

void hiddify_ovpn_tls1_prf(const uint8_t *secret_ptr, size_t secret_len, const uint8_t *seed_ptr, size_t seed_len, size_t out_len, HiddifyBuf *out_buf);
void hiddify_ovpn_prf(const uint8_t *secret_ptr, size_t secret_len, const uint8_t *label_ptr, size_t label_len, const uint8_t *cseed_ptr, size_t cseed_len, const uint8_t *sseed_ptr, size_t sseed_len, const uint8_t *csid_ptr, size_t csid_len, const uint8_t *ssid_ptr, size_t ssid_len, size_t out_len, HiddifyBuf *out_buf);
void hiddify_ovpn_derive_key_material_prf(const uint8_t *pre_master_ptr, size_t pre_master_len, const uint8_t *cr1_ptr, size_t cr1_len, const uint8_t *sr1_ptr, size_t sr1_len, const uint8_t *cr2_ptr, size_t cr2_len, const uint8_t *sr2_ptr, size_t sr2_len, const uint8_t *csid8, const uint8_t *ssid8, uint8_t *out256);
int32_t hiddify_ovpn_km2_build(uint8_t server, const uint8_t *pm_ptr, size_t pm_len, const uint8_t *r1_ptr, size_t r1_len, const uint8_t *r2_ptr, size_t r2_len, const uint8_t *opt_ptr, size_t opt_len, const uint8_t *user_ptr, size_t user_len, const uint8_t *pass_ptr, size_t pass_len, const uint8_t *pinfo_ptr, size_t pinfo_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_ovpn_km2_parse(const uint8_t *payload_ptr, size_t payload_len, uint8_t server, COvpnKm2Parsed *out_msg, HiddifyBuf *out_err);

int32_t hiddify_ovpn_ctrl_auth_new(const uint8_t *mat_ptr, size_t mat_len, int32_t key_dir, const uint8_t *auth_ptr, size_t auth_len, uintptr_t *out_handle, size_t *out_digest_size, HiddifyBuf *out_err);
void hiddify_ovpn_ctrl_auth_free(uintptr_t handle);
uintptr_t hiddify_ovpn_ctrl_auth_clone_session(uintptr_t handle);
void hiddify_ovpn_ctrl_auth_seed_next_id(uintptr_t handle, uint32_t next_id, uint32_t now_sec);
void hiddify_ovpn_ctrl_auth_encode(uintptr_t handle, const uint8_t *raw_ptr, size_t raw_len, uint32_t now_sec, HiddifyBuf *out_buf);
uint8_t hiddify_ovpn_ctrl_auth_decode(uintptr_t handle, const uint8_t *raw_ptr, size_t raw_len, int64_t now_ns, HiddifyBuf *out_buf);

int32_t hiddify_ovpn_ctrl_crypt_new(const uint8_t *mat_ptr, size_t mat_len, int32_t key_dir, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_ovpn_ctrl_crypt_free(uintptr_t handle);
uintptr_t hiddify_ovpn_ctrl_crypt_clone_session(uintptr_t handle);
void hiddify_ovpn_ctrl_crypt_seed_next_id(uintptr_t handle, uint32_t next_id, uint32_t now_sec);
void hiddify_ovpn_ctrl_crypt_encode(uintptr_t handle, const uint8_t *raw_ptr, size_t raw_len, uint32_t now_sec, HiddifyBuf *out_buf);
uint8_t hiddify_ovpn_ctrl_crypt_decode(uintptr_t handle, const uint8_t *raw_ptr, size_t raw_len, int64_t now_ns, HiddifyBuf *out_buf);

int32_t hiddify_ovpn_unwrap_crypt_v2_client_key(const uint8_t *wkc_ptr, size_t wkc_len, const uint8_t *skey_ptr, size_t skey_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_ovpn_parse_early_neg_flags(const uint8_t *payload_ptr, size_t payload_len, uint16_t *out_flags, HiddifyBuf *out_err);
int32_t hiddify_ovpn_parse_static_key(const uint8_t *raw_ptr, size_t raw_len, uint8_t *out256, HiddifyBuf *out_err);
int32_t hiddify_ovpn_parse_named_pem(const uint8_t *raw_ptr, size_t raw_len, const uint8_t *typ_ptr, size_t typ_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);

int32_t hiddify_ovpn_aead_new(const uint8_t *km_ptr, size_t km_len, uint8_t server, const uint8_t *cipher_ptr, size_t cipher_len, uint32_t replay_size, int64_t replay_time_ns, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_ovpn_aead_free(uintptr_t handle);
int32_t hiddify_ovpn_aead_encode(uintptr_t handle, uint32_t packet_id, const uint8_t *aad_ptr, size_t aad_len, const uint8_t *payload_ptr, size_t payload_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_ovpn_aead_decode(uintptr_t handle, const uint8_t *aad_ptr, size_t aad_len, const uint8_t *payload_ptr, size_t payload_len, int64_t now_ns, uint32_t *out_packet_id, HiddifyBuf *out_buf, HiddifyBuf *out_err);

int32_t hiddify_ovpn_cbc_new_tls(const uint8_t *km_ptr, size_t km_len, uint8_t server, const uint8_t *cipher_ptr, size_t cipher_len, const uint8_t *auth_ptr, size_t auth_len, uint32_t replay_size, int64_t replay_time_ns, uintptr_t *out_handle, HiddifyBuf *out_err);
int32_t hiddify_ovpn_cbc_new_static(const uint8_t *km_ptr, size_t km_len, int32_t key_dir, const uint8_t *cipher_ptr, size_t cipher_len, const uint8_t *auth_ptr, size_t auth_len, uint32_t send_ts, uint32_t replay_size, int64_t replay_time_ns, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_ovpn_cbc_free(uintptr_t handle);
size_t hiddify_ovpn_cbc_encoded_len(uintptr_t handle, size_t payload_len);
int32_t hiddify_ovpn_cbc_encode(uintptr_t handle, uint32_t packet_id, const uint8_t *payload_ptr, size_t payload_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_ovpn_cbc_decode(uintptr_t handle, const uint8_t *payload_ptr, size_t payload_len, int64_t now_ns, uint32_t *out_packet_id, HiddifyBuf *out_buf, HiddifyBuf *out_err);

int32_t hiddify_ovpn_stream_new(const uint8_t *km_ptr, size_t km_len, uint8_t server, const uint8_t *cipher_ptr, size_t cipher_len, const uint8_t *auth_ptr, size_t auth_len, uint32_t send_ts, uint32_t replay_size, int64_t replay_time_ns, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_ovpn_stream_free(uintptr_t handle);
size_t hiddify_ovpn_stream_encoded_len(uintptr_t handle, size_t payload_len);
int32_t hiddify_ovpn_stream_encode(uintptr_t handle, uint32_t packet_id, const uint8_t *payload_ptr, size_t payload_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_ovpn_stream_decode(uintptr_t handle, const uint8_t *payload_ptr, size_t payload_len, int64_t now_ns, uint32_t *out_packet_id, HiddifyBuf *out_buf, HiddifyBuf *out_err);

int32_t hiddify_ovpn_pkcs7_pad(const uint8_t *in_ptr, size_t in_len, size_t block_size, HiddifyBuf *out_buf);
int32_t hiddify_ovpn_pkcs7_unpad(const uint8_t *in_ptr, size_t in_len, size_t block_size, HiddifyBuf *out_buf, HiddifyBuf *out_err);

uintptr_t hiddify_ovpn_framing_new(uint8_t algorithm, uint8_t swap, uint8_t adaptive, uint8_t compress_outbound, int32_t fragment_size, uint32_t initial_seq, int64_t timeout_ns, size_t max_bytes, size_t max_packet_bytes);
void hiddify_ovpn_framing_free(uintptr_t handle);
void hiddify_ovpn_framing_set_limits(uintptr_t handle, int64_t timeout_ns, size_t max_bytes, size_t max_packet_bytes);
int32_t hiddify_ovpn_framing_encode(uintptr_t handle, const uint8_t *payload_ptr, size_t payload_len, int32_t fragment_size, int64_t now_ns, HiddifyBuf *out_packed, HiddifyBuf *out_err);
int32_t hiddify_ovpn_framing_decode(uintptr_t handle, const uint8_t *payload_ptr, size_t payload_len, int64_t now_ns, uint8_t *out_complete, HiddifyBuf *out_buf, HiddifyBuf *out_err);
int32_t hiddify_ovpn_lz4_decompress_block(const uint8_t *in_ptr, size_t in_len, HiddifyBuf *out_buf, HiddifyBuf *out_err);
uint8_t hiddify_ovpn_mss_clamp_in_place(uint8_t *pkt_ptr, size_t pkt_len, uint16_t max_segment_size);

uintptr_t hiddify_ovpn_rel_out_new(void);
void hiddify_ovpn_rel_out_free(uintptr_t handle);
uint8_t hiddify_ovpn_rel_out_has_capacity(uintptr_t handle);
uint8_t hiddify_ovpn_rel_out_insert(uintptr_t handle, uint32_t packet_id);
void hiddify_ovpn_rel_out_on_incoming(uintptr_t handle, uint8_t opcode, uint32_t packet_id, const uint32_t *ack_ids_ptr, size_t ack_ids_len, HiddifyBuf *out_removed);
size_t hiddify_ovpn_rel_out_pending_ack_count(uintptr_t handle);
void hiddify_ovpn_rel_out_take_acks(uintptr_t handle, size_t max_count, HiddifyBuf *out_acks);
void hiddify_ovpn_rel_out_return_acks(uintptr_t handle, const uint32_t *ack_ids_ptr, size_t ack_ids_len);
uint8_t hiddify_ovpn_rel_out_has_in_flight(uintptr_t handle);
void hiddify_ovpn_rel_out_packets_ready(uintptr_t handle, int64_t now_ns, HiddifyBuf *out_ids);

uintptr_t hiddify_ovpn_rel_in_new(void);
void hiddify_ovpn_rel_in_free(uintptr_t handle);
uint8_t hiddify_ovpn_rel_in_try_insert(uintptr_t handle, uint32_t packet_id);
void hiddify_ovpn_rel_in_next_ordered(uintptr_t handle, HiddifyBuf *out_ids);

int32_t hiddify_ovpn_pipeline_encode_batch(uint8_t codec_kind, uintptr_t codec_handle, uint8_t opcode, uint8_t key_id, const uint8_t *aad_ptr, size_t aad_len, const uint32_t *packet_ids_ptr, size_t count, const uint8_t *packed_payloads_ptr, size_t packed_payloads_len, HiddifyBuf *out_packed, HiddifyBuf *out_err);
void hiddify_ovpn_pipeline_decode_batch(uint8_t codec_kind, uintptr_t codec_handle, uintptr_t framing_handle, uint16_t mss_clamp_size, int64_t now_ns, uint8_t stop_on_decode_err, const uint8_t *packed_inputs_ptr, size_t packed_inputs_len, HiddifyBuf *out_packed);

// --- sing-tun L3/L4 Flow, Fragment, NAT, Rewrite & ICMP Error FFI ---
typedef struct {
    uint8_t ip_version;
    uint8_t protocol;
    size_t transport_offset;
    size_t transport_len;
    uint8_t src_addr[16];
    uint8_t dst_addr[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t tcp_flags;
    uint8_t icmp_type;
    uint8_t fragment;
    uint8_t has_flow;
} CTunForwardPacket;

typedef struct {
    uint8_t ip_version;
    uint8_t protocol;
    size_t payload_offset;
    uint8_t src_addr[16];
    uint8_t dst_addr[16];
    uint16_t src_port;
    uint16_t dst_port;
} CTunEmbeddedPacket;

typedef struct {
    uint8_t protocol;
    uint32_t id;
    size_t offset;
    uint8_t more;
    size_t payload_offset;
    size_t payload_len;
} CTunFragmentInfo;

typedef struct {
    uint8_t is_v6;
    uint8_t src[16];
    uint8_t dst[16];
    uint8_t protocol;
    uint32_t id;
} CTunFragmentKey;

typedef struct {
    uint8_t protocol;
    uint8_t is_v6;
    uint8_t src_addr[16];
    uint16_t src_port;
    uint8_t dst_addr[16];
    uint16_t dst_port;
} CTunFlowKey;

typedef struct {
    uint8_t has_src_addr;
    uint8_t src_addr[16];
    size_t src_addr_len;
    uint16_t src_port;
    uint8_t rewrite_src_port;
    uint8_t has_dst_addr;
    uint8_t dst_addr[16];
    size_t dst_addr_len;
    uint16_t dst_port;
    uint8_t rewrite_dst_port;
} CTunRewriteRule;

typedef struct {
    uint16_t start;
    uint16_t count;
} CTunSelectorRange;

typedef uint8_t (*CClaimSelectorCb)(uintptr_t ctx, uint16_t candidate);

uint8_t hiddify_tun_parse_forward(const uint8_t *pkt_ptr, size_t pkt_len, CTunForwardPacket *out);
void hiddify_tun_parse_transport(const uint8_t *pkt_ptr, size_t pkt_len, size_t offset, size_t len, CTunForwardPacket *io);
void hiddify_tun_skip_ipv6_ext(uint8_t protocol, const uint8_t *payload_ptr, size_t payload_len, uint8_t *out_proto, size_t *out_skip, uint8_t *out_fragment, uint8_t *out_present);
uint8_t hiddify_tun_parse_embedded(const uint8_t *inner_ptr, size_t inner_len, CTunEmbeddedPacket *out);
uint8_t hiddify_tun_parse_fragment(const uint8_t *pkt_ptr, size_t pkt_len, CTunFragmentInfo *out);
uint8_t hiddify_tun_ip_transport_proto(const uint8_t *pkt_ptr, size_t pkt_len, uint8_t *out_proto);

uintptr_t hiddify_tun_frag_table_new(void);
void hiddify_tun_frag_table_free(uintptr_t handle);
uint8_t hiddify_tun_frag_table_insert(uintptr_t handle, CTunFragmentKey key, uint64_t entry_id, size_t received, int64_t now_ns, HiddifyBuf *out_evicted);
uint8_t hiddify_tun_frag_table_remove(uintptr_t handle, CTunFragmentKey key, uint64_t *out_removed_id);
uint8_t hiddify_tun_frag_table_lookup(uintptr_t handle, CTunFragmentKey key, size_t offset, size_t payload_len, uint8_t more, int64_t now_ns, uint64_t *out_entry_id, uint8_t *out_removed);

uintptr_t hiddify_tun_flow_table_new(void);
void hiddify_tun_flow_table_free(uintptr_t handle);
uint8_t hiddify_tun_flow_table_lookup(uintptr_t handle, CTunFlowKey key, uint64_t *out_flow_id);
uint8_t hiddify_tun_flow_table_insert_if_absent(uintptr_t handle, CTunFlowKey key, uint64_t flow_id);
void hiddify_tun_flow_table_replace(uintptr_t handle, CTunFlowKey key, uint64_t flow_id);
void hiddify_tun_flow_table_delete(uintptr_t handle, CTunFlowKey key, uint64_t flow_id);
uint8_t hiddify_tun_within_ranges(const CTunSelectorRange *ranges_ptr, size_t ranges_len, uint16_t selector);
uint8_t hiddify_tun_allocate_selector(const CTunSelectorRange *ranges_ptr, size_t ranges_len, uint32_t *counter, uintptr_t cb_ctx, CClaimSelectorCb claim_cb, uint16_t *out_selector);

uint64_t hiddify_tun_rewrite_addresses(uint8_t *pkt_ptr, size_t pkt_len, uint8_t ip_version, CTunRewriteRule rule);
void hiddify_tun_rewrite(uint8_t *pkt_ptr, size_t pkt_len, uint8_t ip_version, uint8_t protocol, size_t transport_offset, size_t transport_len, CTunRewriteRule rule);
void hiddify_tun_rewrite_raw(uint8_t *pkt_ptr, size_t pkt_len, uint8_t ip_version, uint8_t protocol, size_t transport_offset, size_t transport_len, CTunRewriteRule rule);
void hiddify_tun_clamp_mss(uint8_t *pkt_ptr, size_t pkt_len, uint8_t protocol, size_t transport_offset, size_t transport_len, uint32_t effective_mtu);
void hiddify_tun_recompute_checksums(uint8_t *pkt_ptr, size_t pkt_len, uint8_t ip_version, uint8_t protocol, size_t transport_offset, size_t transport_len);
void hiddify_tun_rewrite_embedded(uint8_t *inner_ptr, size_t inner_len, uint8_t ip_version, uint8_t protocol, size_t payload_offset, const uint8_t *addr_ptr, size_t addr_len, uint16_t selector, uint8_t remap_selector, uint8_t destination_side);
uint8_t hiddify_tun_build_icmp_error(const uint8_t *pkt_ptr, size_t pkt_len, uint8_t error_type, uint8_t has_source, uint8_t source_is_v6, const uint8_t *source_addr16, uint32_t mtu, size_t headroom, HiddifyBuf *out_buf);
void hiddify_tun_build_icmp_error_direct(const uint8_t *pkt_ptr, size_t pkt_len, uint8_t is_v6, uint8_t error_type, const uint8_t *source_addr16, uint32_t mtu, size_t headroom, HiddifyBuf *out_buf);

// --- sing-tun stack_go TCP Kernel (Wheel, Arena, RangeSet, MinMax, CUBIC, BBR, PRR) FFI ---
typedef struct {
    uint64_t start;
    uint64_t end;
} CTunSackBlock;

typedef struct {
    uint64_t start;
    uint64_t end;
    uint8_t fin;
} CTunOooRange;

typedef struct {
    uint32_t time;
    uint32_t value;
} CTunMinMaxSample;

typedef struct {
    CTunMinMaxSample samples[3];
} CTunMinMax;

typedef struct {
    int64_t now_ns;
    int64_t delivered_time_ns;
    int64_t pacing_stamp_ns;
    uint64_t pacing_rate;
    uint32_t effective_mss;
    int64_t smoothed_rtt_us;
    uint32_t cwnd;
    uint32_t cwnd_clamp;
    uint32_t ssthresh;
    uint32_t delivered;
    uint32_t lost;
    uint32_t in_flight;
    uint32_t app_limited;
    uint8_t ca_state;
} CTunBbrConnCtx;

typedef struct {
    uint32_t prior_delivered;
    int64_t delivered;
    int64_t interval_us;
    int64_t rtt_us;
    uint32_t losses;
    uint32_t acked_sacked;
    uint32_t prior_in_flight;
    uint8_t app_limited;
    uint8_t ack_delayed;
} CTunBbrRateSample;

uintptr_t hiddify_tun_wheel_new(int64_t initial_tick);
void hiddify_tun_wheel_free(uintptr_t handle);
void hiddify_tun_wheel_schedule(uintptr_t handle, uint64_t id, int64_t deadline);
void hiddify_tun_wheel_cancel(uintptr_t handle, uint64_t id);
int64_t hiddify_tun_wheel_advance(uintptr_t handle, int64_t now_ns, HiddifyBuf *out_ids);
uint8_t hiddify_tun_wheel_next_deadline(uintptr_t handle, int64_t *out_deadline);

uint8_t *hiddify_tun_region_map(size_t size, size_t *out_len);
void hiddify_tun_region_unmap(uint8_t *ptr, size_t len);
uintptr_t hiddify_tun_arena_new(size_t low_water);
void hiddify_tun_arena_free(uintptr_t handle);
uint8_t *hiddify_tun_arena_acquire(uintptr_t handle);
void hiddify_tun_arena_release(uintptr_t handle, uint8_t *slab, uint8_t discard);
void hiddify_tun_arena_purge(uintptr_t handle);
void hiddify_tun_arena_close(uintptr_t handle);

uintptr_t hiddify_tun_rangeset_new(void);
void hiddify_tun_rangeset_free(uintptr_t handle);
uint8_t hiddify_tun_rangeset_insert(uintptr_t handle, uint64_t start, uint64_t end, uint8_t fin);
uint8_t hiddify_tun_rangeset_first(uintptr_t handle, CTunOooRange *out);
void hiddify_tun_rangeset_remove_below(uintptr_t handle, uint64_t offset);
uint8_t hiddify_tun_rangeset_overlap(uintptr_t handle, uint64_t start, uint64_t end, uint64_t *out_start, uint64_t *out_end);
uint64_t hiddify_tun_rangeset_bytes(uintptr_t handle);
size_t hiddify_tun_rangeset_count(uintptr_t handle);
size_t hiddify_tun_rangeset_blocks(uintptr_t handle, CTunSackBlock *out_blocks, size_t base);

uint32_t hiddify_tun_minmax_reset(CTunMinMax *mm, uint32_t time, uint32_t value);
uint32_t hiddify_tun_minmax_running_max(CTunMinMax *mm, uint32_t window, uint32_t time, uint32_t value);
uint32_t hiddify_tun_minmax_running_min(CTunMinMax *mm, uint32_t window, uint32_t time, uint32_t value);

uint32_t hiddify_tun_cubic_root(uint64_t a);
uintptr_t hiddify_tun_cubic_new(int64_t now_ns, uint64_t sent_tail);
void hiddify_tun_cubic_free(uintptr_t handle);
void hiddify_tun_cubic_tx_start(uintptr_t handle, int64_t now_ns, int64_t idle_nanos);
uint32_t hiddify_tun_cubic_update(uintptr_t handle, int64_t now_ns, uint32_t window, uint32_t acked);
uint32_t hiddify_tun_cubic_ssthresh(uintptr_t handle, uint32_t window);
void hiddify_tun_cubic_set_state(uintptr_t handle, uint8_t new_state, int64_t now_ns, uint64_t sent_tail);
uint8_t hiddify_tun_cubic_acked(uintptr_t handle, int64_t now_ns, int64_t rtt_micros, uint64_t send_unacked, uint64_t sent_tail, uint32_t cwnd, uint8_t in_slow_start, uint8_t pacing_enabled, uint32_t ack_delay_us, uint32_t *out_ssthresh);

uintptr_t hiddify_tun_bbr_new(CTunBbrConnCtx *ctx, uint32_t initial_min_rtt_us);
void hiddify_tun_bbr_free(uintptr_t handle);
void hiddify_tun_bbr_main(uintptr_t handle, CTunBbrConnCtx *ctx, const CTunBbrRateSample *sample);
void hiddify_tun_bbr_tx_start(uintptr_t handle, CTunBbrConnCtx *ctx);
uint32_t hiddify_tun_bbr_undo_window(uintptr_t handle, const CTunBbrConnCtx *ctx);
uint32_t hiddify_tun_bbr_ssthresh(uintptr_t handle, const CTunBbrConnCtx *ctx);
void hiddify_tun_bbr_set_state(uintptr_t handle, const CTunBbrConnCtx *ctx, uint8_t new_state);
uint32_t hiddify_tun_bbr_min_tso_segs(uint64_t pacing_rate);

uint32_t hiddify_tun_prr_reduce(uint32_t in_flight, uint32_t ssthresh, uint32_t prior_cwnd, uint32_t reduction_delivered, uint32_t reduction_out, uint32_t newly_acked_sacked, uint32_t newly_lost, uint8_t unacked_advanced, uint32_t cwnd_clamp);
uint64_t hiddify_tun_pacing_rate(uint32_t mss, uint32_t cwnd, uint32_t ssthresh, uint32_t packets_out, int64_t smoothed_rtt_us);
uint8_t hiddify_tun_parse_ts_opt(const uint8_t *opt_ptr, size_t opt_len, uint32_t *out_val, uint32_t *out_ecr);

// --- WinDivert Filter & Bridge Packet FFI ---
int32_t hiddify_windivert_encode_filter(uint8_t kind, const uint8_t *packed_addrs_ptr, size_t packed_addrs_len, uint16_t port_a, uint16_t port_b, uint64_t *out_flags, HiddifyBuf *out_bytecode, HiddifyBuf *out_err);
void hiddify_bridge_fix_return_checksum(uint8_t *pkt_ptr, size_t pkt_len);
size_t hiddify_bridge_ip_packet_length(const uint8_t *pkt_ptr, size_t pkt_len);
uint8_t hiddify_bridge_parse_transport(const uint8_t *pkt_ptr, size_t pkt_len, uint8_t is_v6, uint8_t *out_protocol, size_t *out_offset, size_t *out_len, uint8_t *out_has_transport, uint8_t *out_fragmented);
uint8_t hiddify_bridge_rewrite_address(uint8_t *pkt_ptr, size_t pkt_len, const uint8_t *addr_ptr, size_t addr_len, uint8_t is_source);
uint8_t hiddify_bridge_rewrite_icmp_error_inner_source(uint8_t *inner_ptr, size_t inner_len, const uint8_t *port_addr_ptr, size_t port_addr_len, uint8_t is_v6);

// --- Compiled RuleSet Evaluator FFI ---
int32_t hiddify_srs_ruleset_compile(const uint8_t *spec_ptr, size_t spec_len, uintptr_t *out_handle, HiddifyBuf *out_err);
void hiddify_srs_ruleset_free(uintptr_t handle);
uint8_t hiddify_srs_ruleset_match(uintptr_t handle, const uint8_t *input_ptr, size_t input_len, uint8_t *out_deferred);
uint8_t hiddify_srs_ruleset_eval_merge(uintptr_t handle, const uint8_t *input_ptr, size_t input_len, uint8_t *out_required, uint8_t *out_satisfied, uint8_t *out_deferred);

// --- MasterDnsVPN Cache, MLQ, FragmentStore & DomainMatcher FFI ---
uintptr_t hiddify_md_cache_new(size_t max_records, int64_t cache_ttl_ns, int64_t pending_timeout_ns);
void hiddify_md_cache_free(uintptr_t handle);
void hiddify_md_cache_patch_response(const uint8_t *resp_ptr, size_t resp_len, const uint8_t *query_ptr, size_t query_len, HiddifyBuf *out_buf);
void hiddify_md_cache_lookup_or_create(uintptr_t handle, const uint8_t *key_ptr, size_t key_len, const uint8_t *domain_ptr, size_t domain_len, uint16_t qtype, uint16_t qclass, int64_t now_ns, uint8_t *out_status, uint8_t *out_dispatch, HiddifyBuf *out_resp);
uint8_t hiddify_md_cache_get_ready(uintptr_t handle, const uint8_t *key_ptr, size_t key_len, const uint8_t *query_ptr, size_t query_len, int64_t now_ns, HiddifyBuf *out_resp);
void hiddify_md_cache_set_ready(uintptr_t handle, const uint8_t *key_ptr, size_t key_len, const uint8_t *domain_ptr, size_t domain_len, uint16_t qtype, uint16_t qclass, const uint8_t *resp_ptr, size_t resp_len, int64_t now_ns);
uint8_t hiddify_md_cache_snapshot(uintptr_t handle, const uint8_t *key_ptr, size_t key_len, HiddifyBuf *out_packed);
uint8_t hiddify_md_cache_has_pending(uintptr_t handle);
size_t hiddify_md_cache_total_count(uintptr_t handle);
void hiddify_md_cache_clear_pending(uintptr_t handle);
uint8_t hiddify_md_cache_encode_binary(uintptr_t handle, int64_t now_ns, size_t *out_count, HiddifyBuf *out_buf);
void hiddify_md_cache_clear_dirty(uintptr_t handle);
int32_t hiddify_md_cache_decode_binary(uintptr_t handle, const uint8_t *data_ptr, size_t data_len, int64_t now_ns, size_t *out_loaded, HiddifyBuf *out_err);

uintptr_t hiddify_md_mlq_new(size_t initial_cap);
void hiddify_md_mlq_free(uintptr_t handle);
uint8_t hiddify_md_mlq_push(uintptr_t handle, int32_t priority, uint64_t key);
uint8_t hiddify_md_mlq_pop(uintptr_t handle, uint64_t *out_key, int32_t *out_priority);
uint8_t hiddify_md_mlq_peek(uintptr_t handle, uint64_t *out_key, int32_t *out_priority);
uint8_t hiddify_md_mlq_peek_priority(uintptr_t handle, int32_t priority, uint64_t *out_key);
uint8_t hiddify_md_mlq_remove(uintptr_t handle, uint64_t key);
size_t hiddify_md_mlq_count(uintptr_t handle, int32_t priority);
size_t hiddify_md_mlq_size(uintptr_t handle);
int32_t hiddify_md_mlq_highest_priority(uintptr_t handle);
void hiddify_md_mlq_keys_up_to(uintptr_t handle, int32_t max_priority, HiddifyBuf *out_keys);
void hiddify_md_mlq_clear(uintptr_t handle, HiddifyBuf *out_keys);

uintptr_t hiddify_md_frag_new(size_t capacity);
void hiddify_md_frag_free(uintptr_t handle);
uint8_t hiddify_md_frag_collect(uintptr_t handle, uint64_t key, const uint8_t *payload_ptr, size_t payload_len, uint8_t fragment_id, uint8_t total_fragments, int64_t now_ns, int64_t retention_ns, HiddifyBuf *out_buf);
void hiddify_md_frag_purge(uintptr_t handle, int64_t now_ns, int64_t retention_ns);
void hiddify_md_frag_remove(uintptr_t handle, uint64_t key);
void hiddify_md_frag_keys(uintptr_t handle, HiddifyBuf *out_keys);

uintptr_t hiddify_md_domain_new(const uint8_t *packed_domains_ptr, size_t packed_domains_len, size_t min_label_length);
void hiddify_md_domain_free(uintptr_t handle);
void hiddify_md_domain_list(uintptr_t handle, HiddifyBuf *out_packed);
void hiddify_md_domain_match(uintptr_t handle, uint8_t has_question, const uint8_t *qname_ptr, size_t qname_len, uint16_t qtype, uint8_t *out_action, HiddifyBuf *out_packed);

// --- stack_go TCP Rate Estimator, Frame Synthesis & Scoreboard/RTT FFI ---
typedef struct {
    int64_t delivered;
    int64_t interval_micros;
    int64_t send_interval_micros;
    int64_t receive_interval_micros;
    int64_t round_trip_micros;
    uint32_t prior_delivered;
    int32_t prior_stamp;
    uint32_t prior_in_flight;
    uint32_t acked_sacked;
    uint32_t losses;
    uint64_t last_end_offset;
    uint8_t app_limited;
    uint8_t retransmitted;
    uint8_t ack_delayed;
    uint8_t valid;
    uint8_t _pad[4];
} CTunRateSample;

typedef struct {
    uint64_t end_offset;
    int32_t sent_at;
    int32_t delivered_stamp;
    int32_t first_sent_stamp;
    uint32_t delivered;
    uint16_t flags;
    uint8_t _pad[2];
} CTunSentDescriptor;

typedef struct {
    uint32_t packets_out;
    uint32_t sacked_out;
    uint32_t lost_out;
    uint32_t retransmit_out;
    uint32_t retransmitted;
} CTunFlightSummary;

void hiddify_tun_rate_descriptor_delivered(uint16_t *desc_flags, int32_t desc_sent_at, uint32_t desc_delivered, int32_t desc_delivered_stamp, int32_t desc_first_sent_stamp, uint64_t desc_end_offset, int32_t *conn_first_sent_stamp, CTunRateSample *sample);
void hiddify_tun_rate_generate(CTunRateSample *sample, uint32_t conn_delivered, int32_t stamp, uint32_t min_rtt_us, uint32_t delivered, uint32_t lost, uint8_t sack_reneging, uint32_t *rate_delivered, uint32_t *rate_interval_micros, uint8_t *rate_app_limited);
uint16_t hiddify_tun_encode_network_header(uint8_t *pkt_ptr, size_t pkt_len, uint8_t ip_version, uint8_t protocol, const uint8_t *src_ptr, size_t src_len, const uint8_t *dst_ptr, size_t dst_len, uint16_t transport_len, uint16_t ident);
uint16_t hiddify_tun_encode_tcp_frame_headers(uint8_t *pkt_ptr, size_t pkt_len, uint8_t ip_version, const uint8_t *src_ptr, size_t src_len, const uint8_t *dst_ptr, size_t dst_len, uint16_t src_port, uint16_t dst_port, uint32_t seq_num, uint32_t ack_num, uint8_t flags, uint16_t window_size, size_t payload_len, uint16_t ident, uint8_t ts_enabled, uint32_t ts_val, uint32_t ts_ecr, const uint64_t *sack_starts, const uint64_t *sack_ends, size_t sack_count, uint32_t client_isn, size_t *out_hdr_len);
size_t hiddify_tun_build_handshake_packet(uint8_t *pkt_ptr, size_t pkt_len, uint8_t ip_version, const uint8_t *src_ptr, size_t src_len, const uint8_t *dst_ptr, size_t dst_len, uint16_t src_port, uint16_t dst_port, uint32_t seq_num, uint32_t ack_num, uint8_t flags, uint16_t window_size, uint16_t local_mss, uint8_t ws_enabled, uint8_t local_ws, uint8_t sack_permitted, uint8_t ts_enabled, uint32_t ts_val, uint32_t ts_ecr, uint16_t ident);
size_t hiddify_tun_build_no_flow_reset(uint8_t *out_ptr, size_t out_len, uint8_t ip_version, const uint8_t *src_ptr, size_t src_len, const uint8_t *dst_ptr, size_t dst_len, const uint8_t *in_tcp_ptr, size_t in_tcp_len, uint16_t ident);
size_t hiddify_tun_parse_sack_blocks(const uint8_t *opt_ptr, size_t opt_len, uint32_t send_isn, uint64_t send_unacked, int64_t *out_starts, int64_t *out_ends);
size_t hiddify_tun_select_sack_blocks(const int64_t *raw_starts, const int64_t *raw_ends, size_t raw_count, int64_t ack_offset, uint64_t unacked, uint64_t sent, uint8_t *out_is_dsack, uint64_t *out_starts, uint64_t *out_ends);
uint8_t hiddify_tun_encode_udp_header(uint8_t *pkt_ptr, size_t pkt_len, uint8_t ip_version, const uint8_t *src_ptr, size_t src_len, const uint8_t *dst_ptr, size_t dst_len, uint16_t src_port, uint16_t dst_port, const uint8_t *payload_ptr, size_t payload_len, uint16_t ident, uint8_t checksum_offload);
void hiddify_tun_summarize_flight(const CTunSentDescriptor *entries_ptr, size_t entries_len, uint8_t sack_permitted, uint32_t reno_sacked, CTunFlightSummary *out_summary);
void hiddify_tun_update_rtt_rto(int64_t sequence_rtt_us, int32_t *smoothed_rtt, int32_t *rtt_var, int32_t *rto);

#ifdef __cplusplus
}
#endif

#endif // HIDDIFY_RS_H
