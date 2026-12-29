# vi:set ft=perl ts=4 sw=4 et fdm=marker:

# The display reads the peers of an upstream group. With a `zone` they are in
# shared memory, under a rwlock that nginx takes to choose a peer. nginx does
# not release that lock when a worker dies with it, so a death in the middle of
# a display stopped every worker that proxies to the group. The mutex of the
# zone's slab pool is released, with "was locked by" in the log.
#
# There is no way to ask for a death at that moment, so this keeps the worker
# busy with displays of a group with many peers and kills it until the log says
# that the mutex was held. It starts nginx itself, since the servers of
# Test::Nginx are not meant to lose their workers.

use strict;
use warnings;

use File::Temp qw(tempdir);
use IO::Socket::INET;
use POSIX qw(WNOHANG);
use Test::More;
use Time::HiRes qw(sleep time);

my $nginx = $ENV{TEST_NGINX_BINARY} || 'nginx';
my $peers = 2000;
my $rounds = 600;
my $locked = qr/shared memory zone "peers" was locked by/;

local $SIG{PIPE} = 'IGNORE';

my $dir = tempdir(CLEANUP => 1);
my $port = do {
    my $s = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1')
        or die "no free port: $!";
    $s->sockport;
};

# None but the first is ever used.
my $down = join '', map {
    "server 127.1." . ($_ >> 8) . '.' . ($_ & 255) . ":$port down;\n"
} 1 .. $peers;

open my $fh, '>', "$dir/nginx.conf" or die "nginx.conf: $!";
print $fh <<"_EOC_";
daemon off;
worker_processes 1;
pid $dir/nginx.pid;
error_log $dir/error.log notice;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path $dir/body;
    proxy_temp_path $dir/proxy;
    fastcgi_temp_path $dir/fastcgi;
    uwsgi_temp_path $dir/uwsgi;
    scgi_temp_path $dir/scgi;
    vhost_traffic_status_zone;
    upstream group {
        zone peers 4m;
        server 127.0.0.1:$port max_fails=0;
        $down
    }
    server {
        listen 127.0.0.1:$port;
        location /pid { return 200 "\$pid"; }
        location /proxy { proxy_pass http://group/pid; }
        location /status {
            vhost_traffic_status_display;
            vhost_traffic_status_display_format json;
        }
    }
}
_EOC_
close $fh;

sub connection {
    return IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port", Timeout => 3);
}

# The body of the response, or undef when none came within three seconds.
sub get {
    my ($uri) = @_;
    my $s = connection() or return undef;
    print $s "GET $uri HTTP/1.0\r\nHost: a\r\n\r\n";

    my ($res, $end) = ('', time + 3);
    while ((my $left = $end - time) > 0) {
        vec(my $r = '', fileno($s), 1) = 1;
        last unless select($r, undef, undef, $left);
        last unless sysread($s, $res, 65536, length $res);
    }
    return $res =~ s/\A.*?\r\n\r\n//s ? $res : undef;
}

sub wait_for {
    my ($check) = @_;
    my $end = time + 10;
    while (time < $end) {
        return 1 if $check->();
        sleep 0.02;
    }
    return 0;
}

sub error_log {
    open my $log, '<', "$dir/error.log" or return '';
    local $/;
    return <$log> // '';
}

sub serves {
    return defined get('/proxy');
}

my $pid = fork // die "fork: $!";
if (!$pid) {
    open STDERR, '>', "$dir/stderr";
    exec $nginx, '-p', $dir, '-c', "$dir/nginx.conf" or POSIX::_exit(127);
}
wait_for(sub { defined get('/pid') }) or BAIL_OUT("$nginx did not start");

my $all = sub {
    my $n = () = (get('/status') // '')
        =~ /"server":"127\.[^"]*:$port"/g;
    return $n;
};
ok(serves(), 'the group serves');
is($all->(), $peers + 1, 'every peer is displayed');

my ($serving, $round) = (1, 0);
while ($serving && $round++ < $rounds && error_log() !~ $locked) {
    my $worker = get('/pid') // last;

    my $s = connection() or last;
    print $s "GET /status HTTP/1.1\r\nHost: a\r\n\r\n" x 100;

    # The worker waits once the socket is full, so this has to read.
    my $end = time + 0.01 + rand 0.01;
    while (time < $end) {
        vec(my $r = '', fileno($s), 1) = 1;
        next unless select($r, undef, undef, $end - time);
        last unless sysread($s, my $buf, 1048576);
    }
    kill 'KILL', $worker;
    wait_for(sub { error_log() =~ /worker process $worker exited/ });

    $serving = serves();
}

ok($serving, 'requests are proxied after a worker was killed')
    or diag("stopped serving after $round kills");
ok(error_log() =~ $locked, 'a worker died with the lock held')
    or diag("no such death in $round kills");
is($all->(), $peers + 1, 'every peer is still displayed');

kill 'HUP', $pid;
wait_for(sub { error_log() =~ /reconfiguring/ });
sleep 0.5;
ok(serves(), 'requests are proxied after a reload');

my @workers = error_log() =~ /start worker process (\d+)/g;
kill 'TERM', $pid;
wait_for(sub { waitpid($pid, WNOHANG) != 0 }) or do {
    # Workers that spin do not see the signal, and outlive a killed master.
    kill 'KILL', $pid;
    waitpid $pid, 0;
    kill 'KILL', grep { !(error_log() =~ /worker process $_ exited/) } @workers;
};

done_testing();
