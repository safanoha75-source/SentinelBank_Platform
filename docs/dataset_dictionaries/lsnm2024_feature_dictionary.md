# LSNM2024 Network Intrusion — Behavioral Window Feature Dictionary

- **Source Archive:** `data/raw/lsnm2024/LSNM2024 Dataset.zip`
- **SHA-256:** `f8213ac5df47370137b17e9027e10a8b18a52984724ceaa0ccb97b668e5eb254`
- **Window Size:** `100` consecutive packets (mean, std, max, burst sums)
- **Window Population:** `5,924` windows across `16` classes
- **Zero-Topology Rule:** Raw host IPs, MACs, frame numbers, and timestamps are strictly excluded.

| # | Feature Name | Level | Dtype | Missing | Mean | Std |
| :-: | :--- | :--- | :--- | :-: | ---: | ---: |
| 1 | `frame_len_mean` | 100_packet_window | `float32` | 0 | 449.482 | 548.843 |
| 2 | `ip_len_mean` | 100_packet_window | `float32` | 298 | 458.846 | 560.740 |
| 3 | `ip_ttl_mean` | 100_packet_window | `float32` | 298 | 65.652 | 9.241 |
| 4 | `ip_flags_mean` | 100_packet_window | `float32` | 298 | 44.270 | 26.125 |
| 5 | `ip_protocol_mean` | 100_packet_window | `float32` | 5924 | 0.000 | 0.000 |
| 6 | `eth_type_mean` | 100_packet_window | `float32` | 5924 | 0.000 | 0.000 |
| 7 | `frame_depth_mean` | 100_packet_window | `float32` | 0 | 3.367 | 0.450 |
| 8 | `protocol_code_mean` | 100_packet_window | `float32` | 0 | 1.287 | 1.111 |
| 9 | `tcp_flags_mean` | 100_packet_window | `float32` | 1200 | 151.308 | 516.890 |
| 10 | `tcp_syn_mean` | 100_packet_window | `float32` | 0 | 0.128 | 0.155 |
| 11 | `tcp_ack_mean` | 100_packet_window | `float32` | 0 | 0.688 | 0.375 |
| 12 | `tcp_fin_mean` | 100_packet_window | `float32` | 0 | 0.073 | 0.092 |
| 13 | `tcp_rst_mean` | 100_packet_window | `float32` | 0 | 0.058 | 0.151 |
| 14 | `tcp_window_mean` | 100_packet_window | `float32` | 1200 | 44451.094 | 66092.109 |
| 15 | `tcp_len_mean` | 100_packet_window | `float32` | 1200 | 391.363 | 594.596 |
| 16 | `udp_len_mean` | 100_packet_window | `float32` | 4792 | 69.500 | 43.902 |
| 17 | `icmp_type_mean` | 100_packet_window | `float32` | 5014 | 1.022 | 1.423 |
| 18 | `dst_port_mean` | 100_packet_window | `float32` | 898 | 21384.312 | 8940.406 |
| 19 | `src_port_well_known_mean` | 100_packet_window | `float32` | 0 | 0.327 | 0.243 |
| 20 | `arp_request_mean` | 100_packet_window | `float32` | 0 | 0.051 | 0.218 |
| 21 | `arp_reply_mean` | 100_packet_window | `float32` | 0 | 0.000 | 0.002 |
| 22 | `has_http_req_mean` | 100_packet_window | `float32` | 0 | 0.049 | 0.084 |
| 23 | `http_post_mean` | 100_packet_window | `float32` | 0 | 0.000 | 0.005 |
| 24 | `http_resp_code_mean` | 100_packet_window | `float32` | 3530 | 271.276 | 85.479 |
| 25 | `uri_len_mean` | 100_packet_window | `float32` | 0 | 1.454 | 3.048 |
| 26 | `uri_special_chars_mean` | 100_packet_window | `float32` | 0 | 0.028 | 0.192 |
| 27 | `uri_sql_pattern_mean` | 100_packet_window | `float32` | 0 | 0.001 | 0.008 |
| 28 | `uri_xss_pattern_mean` | 100_packet_window | `float32` | 0 | 0.000 | 0.000 |
| 29 | `delta_time_mean` | 100_packet_window | `float32` | 5024 | 0.065 | 0.088 |
| 30 | `delta_mean_w_mean` | 100_packet_window | `float32` | 5024 | 0.065 | 0.085 |
| 31 | `unique_src_ip_w_mean` | 100_packet_window | `float32` | 0 | 4.480 | 10.519 |
| 32 | `unique_dst_ip_w_mean` | 100_packet_window | `float32` | 0 | 3.213 | 5.114 |
| 33 | `unique_dst_port_w_mean` | 100_packet_window | `float32` | 0 | 9.935 | 8.800 |
| 34 | `frame_len_std` | 100_packet_window | `float32` | 0 | 527.449 | 958.575 |
| 35 | `ip_ttl_std` | 100_packet_window | `float32` | 300 | 2.144 | 7.013 |
| 36 | `delta_time_std` | 100_packet_window | `float32` | 5024 | 0.249 | 0.299 |
| 37 | `unique_src_ip_w_max` | 100_packet_window | `float32` | 0 | 4.536 | 10.521 |
| 38 | `unique_dst_ip_w_max` | 100_packet_window | `float32` | 0 | 3.446 | 5.929 |
| 39 | `unique_dst_port_w_max` | 100_packet_window | `float32` | 0 | 11.655 | 10.488 |
| 40 | `frame_len_max` | 100_packet_window | `float32` | 0 | 2402.277 | 5674.887 |
| 41 | `tcp_syn_sum` | 100_packet_window | `float32` | 0 | 12.838 | 15.468 |
| 42 | `tcp_rst_sum` | 100_packet_window | `float32` | 0 | 5.788 | 15.098 |
| 43 | `arp_request_sum` | 100_packet_window | `float32` | 0 | 5.067 | 21.834 |
| 44 | `arp_reply_sum` | 100_packet_window | `float32` | 0 | 0.025 | 0.178 |
| 45 | `uri_sql_pattern_sum` | 100_packet_window | `float32` | 0 | 0.118 | 0.762 |
| 46 | `uri_xss_pattern_sum` | 100_packet_window | `float32` | 0 | 0.001 | 0.026 |
