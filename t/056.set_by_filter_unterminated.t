# vi:set ft=perl ts=4 sw=4 et fdm=marker:

# The value vhost_traffic_status_set_by_filter parses is not terminated by a
# NUL when it is made of variables, so the search for each of its two slashes
# must stop at its length. TEST 1 is about the first one and TEST 2 about the
# second one.
#
# A search that runs past the end usually finds a NUL before it does any harm,
# so on a normal build these pass either way. It is under AddressSanitizer,
# which fills the memory of the pool, that the worker stops without the bound.

use Test::Nginx::Socket;

# Only the master process writes 'exited on signal'.
master_on();
repeat_each(1);
plan tests => 3 * 4;
no_shuffle();
run_tests();

__DATA__

=== TEST 1: a value with no slash
--- http_config
    vhost_traffic_status_zone;
--- config
    location /v {
        vhost_traffic_status_set_by_filter $vts_value $arg_p;
        add_header X-Vts-Value "[$vts_value]";
    }
--- user_files eval
[['v/file.txt' => 'OK']]
--- request
GET /v/file.txt?p=server
--- response_headers
X-Vts-Value: []
--- no_error_log
exited on signal



=== TEST 2: a value with one slash
--- http_config
    vhost_traffic_status_zone;
--- config
    location /v {
        vhost_traffic_status_set_by_filter $vts_value $arg_p;
        add_header X-Vts-Value "[$vts_value]";
    }
--- user_files eval
[['v/file.txt' => 'OK']]
--- request
GET /v/file.txt?p=server/localhost
--- response_headers
X-Vts-Value: []
--- no_error_log
exited on signal



=== TEST 3: a complete value is still found
--- http_config
    vhost_traffic_status_zone;
--- config
    location /v {
        vhost_traffic_status_set_by_filter $vts_value $arg_p;
        add_header X-Vts-Value "[$vts_value]";
    }
--- user_files eval
[['v/file.txt' => 'OK']]
--- request eval
[
    'GET /v/file.txt?p=server/localhost/requestCounter',
    'GET /v/file.txt?p=server/localhost/requestCounter',
]
--- response_headers eval
[
    'X-Vts-Value: []',
    'X-Vts-Value: [1]',
]
--- no_error_log
exited on signal
