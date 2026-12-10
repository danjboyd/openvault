package Vault::Client;

# Fetch secrets from the local vault-agent into locked memory.
# ISC license. See the POD below and docs/client-perl.md.

use strict;
use warnings;
use Carp ();

our $VERSION = '0.000001';

require XSLoader;
XSLoader::load('Vault::Client', $VERSION);

sub fetch {
    my ($class, $name) = @_;
    Carp::croak('usage: Vault::Client->fetch($name)') unless defined $name;
    my ($ptr, $code, $msg) = _fetch("$name");
    die Vault::Client::Error->_new($code, $msg) unless $ptr;
    return Vault::Client::Secret->_new($ptr);
}

package Vault::Client::Secret;

use strict;
use warnings;
use Carp ();
use Scalar::Util ();

# Library handle => address of the one object that owns it. A copy of the
# object made behind our back (Clone, a hand-made bless) doesn't match, so
# it can neither read the secret nor free it twice.
our %LIVE;
# Handles inside with_bytes: a wipe from the callback waits until it returns
# (the library holds the secret's lock for the call; freeing then would
# deadlock).
our %BUSY;

use overload
    '""'     => sub { 'Vault::Client::Secret(redacted)' },
    'bool'   => sub { 1 },
    fallback => 1;

sub _new {
    my ($class, $ptr) = @_;
    my $self = bless \(my $h = $ptr), $class;
    Internals::SvREADONLY($$self, 1);
    $LIVE{$ptr} = Scalar::Util::refaddr($self);
    return $self;
}

sub _ptr {
    my ($self) = @_;
    my $ptr = $$self;
    Carp::croak('Vault::Client::Secret: secret is closed')
        unless $ptr && ($LIVE{$ptr} // "") eq Scalar::Util::refaddr($self);
    return $ptr;
}

sub with_bytes {
    my ($self, $cb) = @_;
    Carp::croak('with_bytes needs a code reference') unless ref $cb eq 'CODE';
    my $ptr = $self->_ptr;
    Carp::croak('with_bytes is already running') if $BUSY{$ptr};
    local $BUSY{$ptr} = 1;
    my ($ret, $ok, $err);
    {
        local $@;
        $ok = eval { $ret = Vault::Client::_with_bytes($ptr, $cb, $self); 1 };
        $err = $@;
    }
    delete $BUSY{$ptr};
    $self->wipe if ($LIVE{$ptr} // '') eq 'pending';
    die $err unless $ok;
    return $ret;
}

sub wipe {
    my ($self) = @_;
    my $ptr = $$self;
    return unless $ptr && exists $LIVE{$ptr};
    my $owner = $LIVE{$ptr};
    if ($owner eq 'pending') {
        return if $BUSY{$ptr};
    } else {
        return unless $owner == Scalar::Util::refaddr($self);
        if ($BUSY{$ptr}) {    # called from inside with_bytes
            $LIVE{$ptr} = 'pending';
            return;
        }
    }
    delete $LIVE{$ptr};
    Vault::Client::_free($ptr);
    Internals::SvREADONLY($$self, 0);
    $$self = 0;
    Internals::SvREADONLY($$self, 1);
    return;
}

sub close { $_[0]->wipe }

sub DESTROY { $_[0]->wipe }

sub expose_as_str_unsafe {
    my ($self) = @_;
    my $copy;
    $self->with_bytes(sub { $copy = ${ $_[0] } });
    return $copy;
}

sub _refuse { Carp::croak('Vault::Client::Secret cannot be serialized or copied') }
sub STORABLE_freeze { _refuse() }
sub STORABLE_thaw   { _refuse() }
sub STORABLE_attach { _refuse() }
sub TO_JSON         { _refuse() }
sub FREEZE          { _refuse() }
sub THAW            { _refuse() }

# New ithreads get undef instead of a copy.
sub CLONE_SKIP { 1 }

package Vault::Client::Error;

use strict;
use warnings;

use overload '""' => sub { $_[0]{message} }, fallback => 1;

sub _new {
    my ($class, $code, $message) = @_;
    return bless { code => $code, message => "vault: $message" }, $class;
}

# Positive: the protocol's error code (2 denied, 5 revoked, ...).
# -1: anything else (agent unreachable, bad name, malformed reply).
sub code    { $_[0]{code} }
sub message { $_[0]{message} }

1;

__END__

=head1 NAME

Vault::Client - fetch secrets from vault-agent into locked memory

=head1 SYNOPSIS

    use Vault::Client;

    my $s = Vault::Client->fetch('db/prod/password');
    $s->with_bytes(sub { my ($ref) = @_; connect_db($$ref) });
    $s->wipe;

=head1 DESCRIPTION

The secret's bytes stay in the library's locked, wipe-on-release memory.
C<with_bytes> calls your sub with a reference to a read-only scalar whose
buffer is that memory. After the sub returns, the scalar is emptied: a
reference you kept sees C<"">.

B<Copying C<$$ref> into another variable makes an ordinary Perl string
that can never be wiped.> So does a regex match with captures on it, and
C<expose_as_str_unsafe>. Pass C<$$ref> straight to the function that
needs it.

Call C<wipe> (or C<close>) as soon as you're done. Waiting for the object
to go out of scope works, but is an anti-pattern for long-lived scopes.

Stringification gives C<Vault::Client::Secret(redacted)>. Storable,
JSON (C<TO_JSON>) and CBOR/Sereal (C<FREEZE>) refuse. A secret fetched
before C<fork> croaks in the child.

Errors are C<Vault::Client::Error> objects: C<code> is the protocol's
error code when positive, -1 otherwise; C<message> is the text.

=cut
