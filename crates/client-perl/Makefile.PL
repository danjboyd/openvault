# Vault::Client: build against libvaultclient (crates/client-ffi).
#   OPENVAULT_LIBDIR=/path/to/target/release perl Makefile.PL && make
use strict;
use warnings;
use Config;
use ExtUtils::MakeMaker;

my $lib = $ENV{OPENVAULT_LIBDIR}
    or die "Set OPENVAULT_LIBDIR to the directory holding libvaultclient.so\n";
my $inc = $ENV{OPENVAULT_INCLUDE} || '../client-ffi/include';

# On Windows (Strawberry Perl's gcc), link the DLL itself: the MSVC
# toolchain's vaultclient.lib is a static library for MSVC, not for gcc.
my @link = $^O eq 'MSWin32'
    ? (LIBS => ["-L$lib -l:vaultclient.dll"])
    : (LIBS => ["-L$lib -lvaultclient"],
       LDDLFLAGS => "$Config{lddlflags} -Wl,-rpath,$lib");

WriteMakefile(
    NAME             => 'Vault::Client',
    VERSION_FROM     => 'lib/Vault/Client.pm',
    ABSTRACT         => 'Fetch secrets from vault-agent into locked memory',
    LICENSE          => 'open_source',
    MIN_PERL_VERSION => '5.030',
    INC              => "-I$inc",
    @link,
    CCFLAGS          => "$Config{ccflags} -Wall",
);
