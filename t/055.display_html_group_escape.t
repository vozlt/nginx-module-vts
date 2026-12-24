# vi:set ft=perl ts=4 sw=4 et fdm=marker:

# The name of a filter group can come from the request, through the second
# argument of vhost_traffic_status_filter_by_set_key, and the page writes it
# with innerHTML. JSON does not escape < and >, so the page has to.
#
# The script runs in the browser, so this only checks that no heading takes
# the name of a group as it is. The page has two of them, for the filters and
# for the upstreams, and a body check passes on the first match: the first
# test is the one that fails when either is left out.

use Test::Nginx::Socket;

plan tests => repeat_each(2) * blocks() * 2;
no_shuffle();
run_tests();

__DATA__

=== TEST 1: no heading takes the name of a group as it is
--- http_config
    vhost_traffic_status_zone;
--- config
    location /status {
        vhost_traffic_status_display;
        vhost_traffic_status_display_format html;
    }
--- request
GET /status
--- response_body_unlike: aHe\('h3', group\)



=== TEST 2: the headings of the groups are still there, escaped
--- http_config
    vhost_traffic_status_zone;
--- config
    location /status {
        vhost_traffic_status_display;
        vhost_traffic_status_display_format html;
    }
--- request
GET /status
--- response_body_like: (?s)aHe\('h3', eHtml\(group\)\).*aHe\('h3', eHtml\(group\)\)
