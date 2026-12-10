# Perl runner of the M4 shared client suite (docs/m4-plan.md): every case in
# tests/shared/cases.txt, Perl's leak rules, the memory scan and fork.
use strict;
use warnings;
use Test::More;
use Storable ();
use JSON::PP ();
use Data::Dumper ();
use Vault::Client;

my @cases;
open my $fh, '<', $ENV{OPENVAULT_CASES} or die "cases: $!";
while (my $line = <$fh>) {
    chomp $line;
    next if $line =~ /^\s*(#|$)/;
    my ($name, $rest) = split /\t/, $line, 2;
    $name = '' if $name eq '""';
    my @f = split ' ', $rest;
    if ($f[0] eq 'ok' && $f[1] eq 'repeat') {
        push @cases, [$name, 'ok', pack('H*', $f[2]) x $f[3]];
    } elsif ($f[0] eq 'ok') {
        push @cases, [$name, 'ok', pack('H*', $f[1])];
    } elsif ($f[0] eq 'ok-inverted') {
        push @cases, [$name, 'inv', pack('H*', $f[1])];   # kept inverted
    } else {
        push @cases, [$name, $f[0], $f[1]];
    }
}
close $fh;
cmp_ok(scalar @cases, '>=', 20, 'cases file read');

# Shared cases. The C ABI reports refused CODE as CODE and other errors as -1.
for my $c (@cases) {
    my ($name, $kind, $want) = @$c;
    if ($kind eq 'ok' || $kind eq 'inv') {
        my $s = Vault::Client->fetch($name);
        my $ok = $s->with_bytes(sub {
            my ($r) = @_;
            return $kind eq 'ok' ? ($$r eq $want ? 1 : 0)
                 : (length($$r) == length($want) && ($$r ^ $want) eq ("\xff" x length $want)) ? 1 : 0;
        });
        ok($ok, "case $name");
        $s->wipe;
    } else {
        my $err = do { local $@; eval { Vault::Client->fetch($name) }; $@ };
        my $code = ref $err ? $err->code : undef;
        my $exp = $kind eq 'refused' ? $want : -1;
        is($code, $exp, "case '$name' fails with $exp");
    }
}

# Leak rules.
{
    my $s = Vault::Client->fetch('app/simple');
    unlike("$s", qr/hunter2/, 'stringify redacted');
    like("$s", qr/redacted/, 'stringify says redacted');
    unlike("x" . $s, qr/hunter2/, 'concatenation redacted');
    ok(!eval { Storable::freeze($s); 1 }, 'Storable refuses');
    ok(!eval { Storable::dclone($s); 1 }, 'dclone refuses');
    ok(!eval { JSON::PP->new->convert_blessed->encode([$s]); 1 }, 'JSON refuses');
    unlike(Data::Dumper::Dumper($s), qr/hunter2/, 'Dumper shows no secret');

    my $kept;
    $s->with_bytes(sub {
        my ($r) = @_;
        ok(!eval { $$r = 'x'; 1 }, 'scalar is read-only');
        ok(!eval { substr($$r, 0, 1) = 'x'; 1 }, 'substr write refused');
        ok(!eval { local $$r = 'x'; 1 }, 'local refused');
        is(length $$r, 7, 'length visible');
        $kept = $r;
    });
    is($$kept, '', 'kept reference sees nothing after with_bytes');

    my $died = do { local $@; eval { $s->with_bytes(sub { die "boom\n" }) }; $@ };
    is($died, "boom\n", 'die in the callback propagates');
    ok($s->with_bytes(sub { ${ $_[0] } eq 'hunter2' }), 'still usable after a die');

    is($s->expose_as_str_unsafe, 'hunter2', 'escape hatch');

    # A copy made behind the library's back can't read or double-free.
    my $copy = bless \(my $h = $$s), ref $s;
    ok(!eval { $copy->with_bytes(sub { 1 }); 1 }, 'forged copy refused');
    undef $copy;
    ok($s->with_bytes(sub { 1 }), 'original intact after the copy is destroyed');

    ok(!eval { $s->with_bytes(sub { $s->with_bytes(sub { 1 }) }); 1 }, 'nested with_bytes refused');
    ok($s->with_bytes(sub { $s->wipe; ${ $_[0] } eq 'hunter2' }), 'wipe inside the callback waits for it');
    ok(!eval { $s->with_bytes(sub { 1 }); 1 }, 'closed after the deferred wipe');
    ok(!eval { $s->with_bytes(sub { 1 }); 1 }, 'closed after wipe');
    $s->wipe;   # twice is fine
}

# Fork: the child croaks instead of reading. Windows has no fork (Perl's
# emulation is threads, which the library refuses), so both fork blocks
# are skipped there.
SKIP: {
    skip 'Windows has no fork', 2 if $^O eq 'MSWin32';
    my $s = Vault::Client->fetch('app/simple');
    my $pid = fork // die "fork: $!";
    if ($pid == 0) {
        my $ok = eval { $s->with_bytes(sub { 1 }); 1 };
        require POSIX;
        POSIX::_exit($ok ? 1 : 0);
    }
    waitpid $pid, 0;
    is($? >> 8, 0, 'forked child refused');
    ok($s->with_bytes(sub { ${ $_[0] } eq 'hunter2' }), 'parent keeps its secret');
    $s->wipe;
}

# exit inside the callback: the jump is held until the library has let go,
# the kept alias is already detached when END runs, and the process exits
# with the callback's code instead of hanging on the secret's lock.
SKIP: {
    skip 'Windows has no fork', 1 if $^O eq 'MSWin32';
    my $pid = fork // die "fork: $!";
    if ($pid == 0) {
        alarm 10;
        my $s = Vault::Client->fetch('app/simple');
        our $kept;
        eval q{ END { $? = 9 if !defined $kept || $$kept ne '' } 1 } or POSIX::_exit(8);
        $s->with_bytes(sub { $kept = $_[0]; exit 3 });
        require POSIX;
        POSIX::_exit(7);    # not reached
    }
    waitpid $pid, 0;
    is($?, 3 << 8, 'exit in the callback exits cleanly, alias detached');
}

# A name with a NUL is refused, never truncated to "app/simple".
{
    my $ok = eval { Vault::Client->fetch("app/simple\0x"); 1 };
    ok(!$ok && ref $@ && $@->code == -1, 'NUL in a name is refused');
}

# Memory scan (Linux /proc). The marker is held inverted only; chunks are
# read into one buffer and inverted in place, so the scan leaves no copies.
SKIP: {
    skip 'no /proc/self/mem', 4 unless $^O eq 'linux' && -r '/proc/self/mem';
    my ($inv) = map { $_->[2] } grep { $_->[0] eq 'scan/marker' } @cases;
    no warnings "portable";   # 64-bit addresses
    my $scan = sub {
        my $n = length $inv;
        open my $maps, '<', '/proc/self/maps' or die $!;
        my @ranges;
        while (<$maps>) {
            my ($lo, $hi, $perm, $path) = /^([0-9a-f]+)-([0-9a-f]+) (\S+)\s+\S+\s+\S+\s+\S+\s*(.*)$/ or next;
            next unless substr($perm, 0, 1) eq 'r';
            next if $path =~ /^\[(vvar|vvar_vclock|vsyscall)\]/;
            push @ranges, [hex $lo, hex $hi];
        }
        close $maps;
        open my $mem, '<:raw', '/proc/self/mem' or die $!;
        my $buf = "\0" x (1 << 20);
        my $mask = "\xff" x (1 << 20);
        my $found = 0;
        for my $r (@ranges) {
            for (my $at = $r->[0]; $at < $r->[1]; $at += 1 << 20) {
                my $want = $r->[1] - $at < (1 << 20) ? $r->[1] - $at : 1 << 20;
                sysseek($mem, $at, 0) or last;
                my $got = sysread($mem, $buf, $want, 0);
                last unless $got;
                $buf ^= substr($mask, 0, $got);    # in place: raw is gone
                my $pos = 0;
                while (($pos = index($buf, $inv, $pos)) >= 0) { $found++; $pos++ }
            }
        }
        $buf ^= $buf;
        close $mem;
        return $found;
    };
    is($scan->(), 0, 'marker absent before the fetch');
    my $s = Vault::Client->fetch('scan/marker');
    cmp_ok($s->with_bytes(sub { $scan->() }), '>=', 1, 'scanner sees the locked buffer');
    $s->wipe;
    is($scan->(), 0, 'marker gone after wipe');
    $s = Vault::Client->fetch('scan/marker');
    my $leak = $s->expose_as_str_unsafe;
    $s->wipe;
    cmp_ok($scan->(), '>=', 1, 'scanner finds the unsafe copy (control)');
}

done_testing;
