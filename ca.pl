#!/usr/bin/perl
# Script to simplify some CA administration.
# Written 2002-04-04 by Jim Lippard.
# Modified 2002-06-11 by Jim Lippard to add MD5 fingerprint display, certificate verification.
# Modified 2011-04-09 by Jim Lippard to fix notification message about expired certs during 2 weeks after expiration.
#    (Check was against $expire_time instead of time().)
# Modified 2012-01-27 by Jim Lippard to scp CRL to internal web server location.
# Modified 2012-06-22 by Jim Lippard to work with subordinate CA. version 1.3.
#    Needs more work... generate CA chain, two CRLs...
# Modified 2013-05-10 by Jim Lippard to use 2048-bit keys and AES-256.
# Modified 2013-06-08 by Jim Lippard to remove extraneous newline from expiration
#   notifications.
# Modified 2014-09-13 by Jim Lippard to make server renewals work regardless
#   of working directory location.
# Modified 2014-10-01 by Jim Lippard to make CRL generation work regardless of
#   working directory location and change destination location.
# Modified 2015-05-30 by Jim Lippard to change location of openssl binary.
# Modified 2015-11-25 by Jim Lippard to use SHA-384 and rename CRL for subordinate CA. (CRL for root CA
#   is not handled by this script.)
# Modified 2014-11-26 by Jim Lippard to update subca creation steps--still needs
#   more work.
# Modified 2017-04-01 by Jim Lippard to fix CRL generation (specify config).
# Modified 2017-05-19 by Jim Lippard to incorporate sign.sh script functionality
#   directly and to add support for subjectAltName extensions.
# Modified 2017-11-18 by Jim Lippard to fix bug in renewal (signing).
# Modified 2018-03-04 by Jim Lippard to copy CRL for OpenVPN.
# Modified 2020-09-28 by Jim Lippard to generate and distribute CRL for root CA.
#    Also added support for multiple subordinate CAs. Needs a bit more attention
#    to detail. E.g., what about root CA actions?
# Modified 2023-09-10 by Jim Lippard to use File::Copy instead of system
#    command, use getopts for root and subordinate CA specification.
# Modified 2023-11-05 by Jim Lippard to separate CRL generation from CRL distribution, not use SSH identity specification
#    for CRL distribution or certificate publication. (Publish still doesn't generate anything.)
# Modified 2023-11-16 by Jim Lippard to update create-rootca.
# Modified 2023-11-20 by Jim Lippard to make subject alt names optional.
#    If none are supplied, the template file won't add an [ alt_names ]
#    section.
# Modified 2026-12-31 by Claude Opus 5.6 at the direction of Jim Lippard for
#    version 2.0, a rewrite following a review of 1.9:
#    Site settings are in ca.conf (default /var/db/CA/ca.conf), with a small
#    ca.conf in each CA's directory; the OpenSSL config is generated for each
#    operation, so there are none to maintain. Several root and subordinate
#    CAs can be used side by side. "ca adopt" takes on an existing CA.
#    Never overwrites a key, certificate or CA. Renewal signs the new
#    certificate first and leaves revoking the old one as a separate step.
#    Subject alternative names (DNS, IP, email) are given on the command line,
#    and renewal reuses the old certificate's. Every command's status is
#    checked, no shell is used, and pledge and unveil are used on OpenBSD.
#    New: ca adopt, ca revoke-subca, ca show, cert export, cert move,
#    cert revoke-old, cert show, crl all, crl-dist all. "cert create" now also
#    signs. list expired and list expiring work. notify covers every CA, and
#    the CAs and revocation lists themselves. No longer needs Time::ParseDate.
# Modified 2026-12-31 by Claude Opus 5.6 at the direction of Jim Lippard to
#    add "ca use", which selects other CAs at the prompt, and to show the
#    selected CAs in the prompt. Also check a CA name given to a command as
#    -r and -s are, so that it cannot name a directory elsewhere. Version 2.1.
# Modified 2026-12-31 by Claude Opus 5.6 at the direction of Jim Lippard to
#    verify certificates only against our own CAs. openssl verify also trusts
#    the system's certificate directory, so "ca adopt" took a subordinate CA
#    for a root CA if its root was installed there. Version 2.1a.
# Modified 2026-12-31 by Claude Opus 5.6 at the direction of Jim Lippard to
#    add "cert list" ("list" remains as a short form), to accept a serial
#    number, with or without .pem, in cert verify, show and fingerprint, and
#    to say what an existing ca.conf records when "ca adopt" finds one.
#    Version 2.2.
# Modified 2026-12-31 by Claude Opus 5.6 at the direction of Jim Lippard to
#    support a dedicated user ("user:" in ca.conf) that owns the CAs: run as
#    root, become that user; run as anyone else, refuse to change anything.
#    Refuse a main ca.conf that someone other than root or the user running
#    this could replace, since it names programs to run. Version 2.3.
# Modified 2026-12-31 by Claude Opus 5.6 at the direction of Jim Lippard to
#    refuse options that a command would ignore: -k without -K in cert renew
#    and cert move, and -k, -K, -n and -m in cert sign. Version 2.3a.
# Modified 2026-12-31 by Claude Opus 5.6 at the direction of Jim Lippard after
#    an outside review: cert verify fails if either revocation list is missing
#    or the subordinate CA is revoked; a revoked subordinate CA cannot issue
#    certificates; renewal takes the Common Name and email address from the
#    certificate rather than the database, which writes some characters
#    differently, and reports a changed subject; PKCS#12 files made with
#    LibreSSL can be read by OpenSSL 3; every value is quoted in the generated
#    OpenSSL config. After a second review: requests with weak or unusual keys
#    are refused; a revoked certificate is renewed only with a new key; a
#    certificate that was issued but could not be installed is reported, with
#    how to revoke it; files are published from private copies, so that the
#    CAs' user cannot have the user running this publish some other file; a
#    second Ctrl-C no longer interrupts the cleanup. New export format,
#    chain: the certificate and the subordinate CA's, without the key.
#    Version 2.4.
# Modified 2027-01-01 by Claude Opus 5.6 at the direction of Jim Lippard
#    cert export, run by a user who cannot read the CA's keys, says so, rather
#    than that there is no key. Version 2.4a.

### Required packages.

require 5.014;
use strict;
use warnings;
use Fcntl qw( :DEFAULT :flock O_NOFOLLOW );
use File::Basename qw( basename dirname );
use File::Temp qw( tempdir );
use Getopt::Std;
use POSIX ();
use Socket qw( inet_pton AF_INET AF_INET6 );
use Text::ParseWords qw( shellwords );
use Time::Local qw( timegm );
use if $^O eq "openbsd", "OpenBSD::Pledge";
use if $^O eq "openbsd", "OpenBSD::Unveil";

### Constants.

my $VERSION = 'ca 2.4a';

my $DEFAULT_CONFIG = '/var/db/CA/ca.conf';
my $CA_CONFIG_NAME = 'ca.conf';     # Each CA's own config, in its directory.

my %COMMANDS = (
    '.', 'List version.',
    '?, help, h', 'List commands.',
    'ca', 'Execute a CA command.',
    'cert', 'Execute a certificate command.',
    'crl [all]', 'Generate the subordinate CA\'s certificate revocation list (all: every CA\'s).',
    'crl-root', 'Generate the root CA\'s certificate revocation list.',
    'crl-dist [all]', 'Distribute the root and subordinate CA\'s revocation lists (all: every CA\'s).',
    'list [type]', 'Same as cert list.',
    'notify', 'Report certificates, CAs and revocation lists about to expire, by email.'
    );

my %CA_COMMANDS = (
    'adopt <name>', 'Start managing a CA directory made by ca.pl 1.9 or earlier.',
    'create-rootca [CN]', 'Create a new root CA (its directory is named by -r).',
    'create-subca [CN]', 'Create a new subordinate CA (-s), signed by the root CA (-r).',
    'list [type]', 'List the root CA\'s certificates (subordinate CAs).',
    'publish', 'Publish the CA certificates and chain to the web.',
    'revoke-subca <name|serial>', 'Revoke a subordinate CA\'s certificate.',
    'show', 'List the CAs, what signed them, and when they expire.',
    'use <root> <sub>', 'At the prompt, select other CAs (either name alone will do).'
    );

my %CERT_COMMANDS = (
    'create <file> [name ...]', 'Create a key and a certificate.',
    'decrypt <file>', 'Same as export <file> key.',
    'export <file> <format>', 'Write the files a service needs, with a decrypted key.',
    'fingerprint <file|serial>', 'Display certificate and public key fingerprints.',
    'list [type]', 'List the certificates issued by the subordinate CA.',
    'move <file> <old CA> [name ...]', 'Issue a certificate from this CA for one issued by another.',
    'renew <file> [name ...]', 'Renew a certificate (+name adds a name, -name removes one).',
    'revoke <file> [reason]', 'Revoke the current certificate.',
    'revoke-old <file> [serial]', 'Revoke the certificates that a renewal has replaced.',
    'show <file|serial>', 'Display a certificate.',
    'sign <file> [name ...]', 'Sign certs/<file>.csr.',
    'sslwrap <file>', 'Same as export <file> stunnel.',
    'verify <file|serial> [purpose]', 'Verify a certificate, including revocation.'
    );

my %EXPORT_FORMATS = (
    'chain', 'Proxmox and others: certificate, subordinate CA (no key)',
    'courier', 'Courier: one file, certificate then decrypted key',
    'der', 'the certificate in DER format (no key)',
    'ipmi', 'IPMI: .cert (certificate, subordinate CA, root) and .pem (decrypted key)',
    'key', 'the decrypted key only',
    'p12', 'PKCS#12 (macOS, Android, Firefox), protected by an export password',
    'qnap', 'QNAP: certificate, decrypted key, and intermediate (subordinate CA, root)',
    'server', 'Postfix, Dovecot, httpd: .crt (certificate, subordinate CA) and .key (decrypted)',
    'stunnel', 'stunnel: one file, decrypted key then certificate'
    );

my @LIST_TYPES = ('all', 'valid', 'expired', 'expiring', 'revoked');

my @REASONS = ('unspecified', 'keyCompromise', 'CACompromise', 'affiliationChanged',
	       'superseded', 'cessationOfOperation');

# Config fields: [ default, pattern, what is expected ]. A field with an
# undef default is optional.
my $NUMBER = qr/\A[1-9]\d{0,4}\z/;
my $PATH = qr{\A/[^\0-\x1f]+\z};
my $KEY_TYPE = qr/\A(?:rsa:(?:2048|3072|4096)|ec:(?:prime256v1|secp384r1))\z/;
my $CA_NAME = qr/\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z/;
my $TEXT = qr/\A[^\0-\x1f\x7f]+\z/;
my $URL = qr{\Ahttps?://[A-Za-z0-9.:/%_~-]+\z};
my $EMAIL = qr/\A[A-Za-z0-9][\w.+-]*\@[A-Za-z0-9][A-Za-z0-9.-]*\z/a;

my %CA_FIELDS = ( # Allowed in the main config and in each CA's.
    'crl-url' => [undef, $URL, 'an http or https URL, with %c for the CA name'],
    'crl-days' => [45, $NUMBER, 'a number of days'],
    'cert-days' => [365, $NUMBER, 'a number of days'],
    'cert-key' => ['rsa:2048', $KEY_TYPE, 'rsa:2048, rsa:3072, rsa:4096, ec:prime256v1 or ec:secp384r1'],
    'digest' => ['sha384', qr/\Asha(?:256|384|512)\z/, 'sha256, sha384 or sha512'],
    'country' => [undef, qr/\A[A-Z]{2}\z/, 'a two-letter code'],
    'state' => [undef, $TEXT, 'text'],
    'locality' => [undef, $TEXT, 'text'],
    'organization' => [undef, $TEXT, 'text'],
    'organizational-unit' => [undef, $TEXT, 'text'],
    'contact' => [undef, $EMAIL, 'an email address'],
    );

my %MAIN_FIELDS = (
    %CA_FIELDS,
    'default-rootca' => [undef, $CA_NAME, 'a directory name'],
    'default-subca' => [undef, $CA_NAME, 'a directory name'],
    'rootca-key' => ['rsa:4096', $KEY_TYPE, 'a key type'],
    'subca-key' => ['rsa:4096', $KEY_TYPE, 'a key type'],
    'rootca-days' => [7300, $NUMBER, 'a number of days'],
    'subca-days' => [3650, $NUMBER, 'a number of days'],
    'notify-days' => [14, $NUMBER, 'a number of days'],
    'notify-from' => [undef, $EMAIL, 'an email address'],
    'publish-dest' => [undef, qr{\A(?:[\w.-]+\@)?[A-Za-z0-9][\w.-]*:/[\w./-]+\z}, '[user@]host:/directory'],
    'publish-port' => [22, $NUMBER, 'a port number'],
    'user' => [undef, qr/\A[a-z_][a-z0-9_-]{0,30}\z/, 'a user name'],
    'openssl' => ['/usr/bin/openssl', $PATH, 'an absolute path'],
    'scp' => ['/usr/bin/scp', $PATH, 'an absolute path'],
    'sendmail' => ['/usr/sbin/sendmail', $PATH, 'an absolute path'],
    );

my %SUB_FIELDS = (
    %CA_FIELDS,
    'type' => [undef, qr/\A(?:root|sub)\z/, 'root or sub'],
    'parent' => [undef, $CA_NAME, 'the directory name of the root CA'],
    );

# X.509 subject fields, in order, and the config fields they come from.
my @SUBJECT = (['C', 'country'], ['ST', 'state'], ['L', 'locality'],
	       ['O', 'organization'], ['OU', 'organizational-unit']);

my $MAX_APPLE_DAYS = 825; # Apple refuses longer-lived server certificates.
my $CRL_WARN_DAYS = 7;    # notify reports a CRL this close to expiring.
my $DAY = 60 * 60 * 24;

my $USAGE = "Usage: ca.pl [-hVyK] [-c config] [-r rootCA] [-s subCA] [-n common name]\n" .
    "             [-m contact email] [-k key type] [-d days] [command]\n";

### Variables.

my (%opts, %main, $CA_ROOT, $OPENSSL, $rootca, $subca, $is_openssl3);
my $ca_uid;    # The user: who owns the CAs, if ca.conf names one.
my @args;      # Words of the current command not yet used.
my $work_dir;  # Private temporary directory, removed by END.
my $publish_dir; # The same, in /tmp, for whoever publishes.
my $lock_fh;

### Main program.

$| = 1;
srand (); # Before unveil, since it may read a random device.
umask (077);
delete @ENV{qw( OPENSSL_CONF SSLEAY_CONF OPENSSL_MODULES OPENSSL_ENGINES )};

# So that END runs. (Ctrl-C at an openssl prompt ends openssl, and is
# reported by &run.) Once we are cleaning up, do nothing: there may be a
# decrypted key in the work directory.
my $finishing;
$SIG{INT} = $SIG{TERM} = $SIG{HUP} = sub { die "Caught SIG$_[0], aborting.\n" if (!$finishing); };

getopts ('c:r:s:n:m:k:d:yKhV', \%opts) || die $USAGE;
if ($opts{'V'}) {
    print "$VERSION\n";
    exit;
}
if ($opts{'h'}) {
    &print_help;
    exit;
}
&check_options;
&read_main_config ($opts{'c'} // $DEFAULT_CONFIG);
$rootca = $opts{'r'} // $main{'default-rootca'};
$subca = $opts{'s'} // $main{'default-subca'};
&become_ca_user;
&restrict_process;
$is_openssl3 = (&capture ($OPENSSL, 'version') =~ /\AOpenSSL [3-9]/);

# Clean up here and not only in END, where Perl calls no signal handlers and a
# second Ctrl-C would kill us part way.
my $succeeded = eval { @ARGV ? &run_command_line : &run_prompt; 1 };
my $error = $@;
$finishing = 1;
&cleanup;
print STDERR $error if (!$succeeded);
exit ($succeeded ? 0 : 1);

END {
    local $?;
    $SIG{INT} = $SIG{TERM} = $SIG{HUP} = 'IGNORE';
    &cleanup;
}

### Subroutines: the main program.

sub run_command_line {
    @args = @ARGV;
    &execute_command;
}

sub run_prompt {
    while (1) {
	print "\nCA " . ($rootca // '(none)') . "/" . ($subca // '(none)') . "> ";
	my $line = <STDIN>;
	last if (!defined ($line));
	chomp ($line);
	@args = shellwords ($line);
	if (!@args) {
	    print "Unbalanced quotes.\n" if ($line =~ /\S/);
	    next;
	}
	last if ($args[0] eq 'quit' || $args[0] eq 'q' || $args[0] eq 'exit');
	eval { &execute_command; };
	print STDERR $@ if ($@);
	&cleanup;
    }
    print "\n";
}

### Subroutines: setup.

sub check_options {
    die "Invalid -r \"$opts{'r'}\", expected a directory name.\n" if (defined ($opts{'r'}) && $opts{'r'} !~ $CA_NAME);
    die "Invalid -s \"$opts{'s'}\", expected a directory name.\n" if (defined ($opts{'s'}) && $opts{'s'} !~ $CA_NAME);
    die "Invalid -d \"$opts{'d'}\", expected a number of days.\n" if (defined ($opts{'d'}) && $opts{'d'} !~ $NUMBER);
    die "Invalid -k \"$opts{'k'}\", expected $CA_FIELDS{'cert-key'}[2].\n" if (defined ($opts{'k'}) && $opts{'k'} !~ $KEY_TYPE);
    die "Invalid -m \"$opts{'m'}\", expected an email address.\n" if (defined ($opts{'m'}) && $opts{'m'} !~ $EMAIL);
    die "Invalid -n, expected 1 to 64 printable characters.\n" if (defined ($opts{'n'}) && ($opts{'n'} !~ $TEXT || length ($opts{'n'}) > 64));
}

# Reads "field: value" lines. A line starting with # is a comment; a # later
# in a line is part of the value.
sub read_config {
    my ($file, $fields, @owners) = @_;
    my (%config, $fh, @stat);

    sysopen ($fh, $file, O_RDONLY) || die "Cannot open config $file: $!\n";
    @stat = stat ($fh);
    die "Config $file must be owned by root or by you.\n" if (!grep { $stat[4] == $_ } (0, $>, @owners));
    die "Config $file must not be writable by group or others.\n" if ($stat[2] & 022);
    while (<$fh>) {
	chomp;
	next if (/\A\s*(?:#|\z)/);
	my ($field, $value) = /\A\s*([a-z-]+):\s*(.*?)\s*\z/;
	die "$file line $.: expected \"field: value\".\n" if (!defined ($field));
	die "$file line $.: unknown field \"$field\".\n" if (!$fields->{$field});
	die "$file line $.: \"$field\" is given twice.\n" if (exists ($config{$field}));
	die "$file line $.: \"$field\" must be $fields->{$field}[2], not \"$value\".\n" if ($value !~ $fields->{$field}[1]);
	$config{$field} = $value;
    }
    close ($fh);
    return (%config);
}

sub read_main_config {
    my ($file) = @_;
    my ($field);

    die "Config file must be an absolute path: $file\n" if ($file !~ m{\A/});
    # Whoever can replace the file in its directory controls it too. The sticky
    # bit lets others create files there without that.
    my @stat = stat (dirname ($file));
    die "Cannot read " . dirname ($file) . ": $!\n" if (!@stat);
    die dirname ($file) . " must be owned by root or by you, since it holds $CA_CONFIG_NAME.\n" if ($stat[4] != 0 && $stat[4] != $>);
    die dirname ($file) . " is writable by others, who could replace $CA_CONFIG_NAME. Set its sticky bit (chmod +t).\n" if (($stat[2] & 022) && !($stat[2] & 01000));
    %main = &read_config ($file, \%MAIN_FIELDS);
    foreach $field (keys (%MAIN_FIELDS)) {
	$main{$field} //= $MAIN_FIELDS{$field}[0];
    }
    $CA_ROOT = dirname ($file);
    $OPENSSL = $main{'openssl'};
    die "$OPENSSL is not executable; set \"openssl:\" in $file.\n" if (!-x $OPENSSL);
}

# Root becomes the user that owns the CAs, permanently, so that openssl does
# not run as root and new files have the right owner.
sub become_ca_user {
    return if (!defined ($main{'user'}));
    my ($uid, $gid) = (getpwnam ($main{'user'}))[2, 3];

    die "There is no user $main{'user'}, named in $CA_ROOT/$CA_CONFIG_NAME.\n" if (!defined ($uid));
    die "The user in $CA_ROOT/$CA_CONFIG_NAME must not be root.\n" if ($uid == 0);
    $ca_uid = $uid;
    return if ($> != 0);
    $) = "$gid $gid"; # Also drops root's other groups.
    $( = $gid;
    POSIX::setgid ($gid);
    POSIX::setuid ($uid);
    my %groups = map { $_ => 1 } (split (/ /, $(), split (/ /, $)));
    die "Could not become $main{'user'}.\n" if ($< != $uid || $> != $uid || join (' ', keys (%groups)) ne $gid || POSIX::setuid (0));
}

# Anyone may list; only the CAs' user may change anything or use a key.
sub need_ca_user {
    die "Only $main{'user'} can do this. Run ca.pl with: doas -u $main{'user'}\n" if (defined ($ca_uid) && $> != $ca_uid);
}

# The programs run here (openssl, scp, sendmail) are not confined by this:
# exec clears both the pledge and the unveils. It confines this script.
sub restrict_process {
    chdir ($CA_ROOT) || die "Cannot chdir to $CA_ROOT: $!\n";
    return if ($^O ne 'openbsd');

    my %unveils = ($CA_ROOT, 'rwc', '/tmp', 'rwc', '/dev/null', 'rwc', $OPENSSL, 'rx', $main{'scp'}, 'rx', $main{'sendmail'}, 'rx');
    foreach my $path (keys (%unveils)) {
	OpenBSD::Unveil::unveil ($path, $unveils{$path}) || die "Cannot unveil $path: $!\n";
    }
    OpenBSD::Unveil::unveil () || die "Cannot lock unveil: $!\n";
    OpenBSD::Pledge::pledge (qw( rpath wpath cpath fattr flock proc exec )) || die "Cannot pledge: $!\n";
}

### Subroutines: running other programs.

# Runs a command without a shell, and dies unless it succeeds.
sub run {
    my (@command) = @_;

    system { $command[0] } @command;
    &check_status (@command);
}

# The start of an openssl verify command that trusts only $ca_crt. With
# -CAfile alone, openssl also trusts its default certificate directory; an
# empty directory takes that one's place.
sub verify_command {
    my ($ca_crt) = @_;
    my $empty = &work_dir . "/empty";

    if (!-d $empty) {
	mkdir ($empty) || die "Cannot create $empty: $!\n";
    }
    return ($OPENSSL, 'verify', '-CAfile', $ca_crt, '-CApath', $empty, ($is_openssl3 ? '-no-CAstore' : ()));
}

sub capture {
    my (@command) = @_;
    my ($fh, $output);

    open ($fh, '-|', @command) || die "Could not run $command[0]: $!\n";
    { local $/; $output = <$fh> // ''; }
    close ($fh);
    &check_status (@command);
    return ($output);
}

sub check_status {
    my (@command) = @_;
    my $status = $?;
    my $name = basename ($command[0]) . (defined ($command[1]) && $command[1] =~ /\A[a-z]/ ? " $command[1]" : '');

    die "Could not run $command[0]: $!\n" if ($status == -1);
    die "$name was interrupted (signal " . ($status & 127) . ").\n" if ($status & 127);
    die "$name failed (exit status " . ($status >> 8) . ").\n" if ($status >> 8);
}

### Subroutines: files.

# A private directory beside the CAs, so that finished files can be moved
# into place with rename or link.
sub work_dir {
    if (!defined ($work_dir)) {
	&need_ca_user;
	$work_dir = eval { tempdir ('.work.XXXXXXXXXX', DIR => $CA_ROOT) };
	die "Cannot create a temporary directory in $CA_ROOT: $!\n" if (!defined ($work_dir));
    }
    return ($work_dir);
}

sub cleanup {
    if (defined ($work_dir)) {
	&remove_tree ($work_dir) if (-d $work_dir);
	undef $work_dir;
    }
    if (defined ($publish_dir)) {
	&remove_tree ($publish_dir) if (-d $publish_dir);
	undef $publish_dir;
    }
    if ($lock_fh) {
	close ($lock_fh);
	undef $lock_fh;
    }
}

sub remove_tree {
    my ($dir) = @_;
    my ($dh, $entry);

    opendir ($dh, $dir) || return;
    foreach $entry (grep { $_ ne '.' && $_ ne '..' } readdir ($dh)) {
	if (-d "$dir/$entry" && !-l "$dir/$entry") {
	    &remove_tree ("$dir/$entry");
	}
	else {
	    unlink ("$dir/$entry");
	}
    }
    closedir ($dh);
    rmdir ($dir) || warn "Could not remove $dir: $!\n";
}

sub lock_cas {
    return if ($lock_fh);
    &need_ca_user;
    sysopen ($lock_fh, "$CA_ROOT/.lock", O_WRONLY | O_CREAT | O_NOFOLLOW, 0600) || die "Cannot open $CA_ROOT/.lock: $!\n";
    if (!flock ($lock_fh, LOCK_EX | LOCK_NB)) {
	undef $lock_fh;
	die "Another ca.pl is changing the CAs.\n";
    }
}

sub write_file {
    my ($file, $mode, @lines) = @_;
    my ($fh);

    sysopen ($fh, $file, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, $mode) || die "Cannot write $file: $!\n";
    (print $fh @lines) || die "Cannot write $file: $!\n";
    chmod ($mode, $fh) || die "Cannot set the mode of $file: $!\n";
    close ($fh) || die "Cannot write $file: $!\n";
}

sub read_file {
    my ($file) = @_;
    my ($fh, $content);

    open ($fh, '<', $file) || die "Cannot open $file: $!\n";
    { local $/; $content = <$fh> // ''; }
    close ($fh);
    return ($content);
}

# Moves a finished file into place and never replaces one: link fails if the
# name exists.
sub install_new {
    my ($from, $to, $mode) = @_;

    chmod ($mode, $from) || die "Cannot set the mode of $from: $!\n";
    link ($from, $to) || die "Cannot create $to: $!\n";
    unlink ($from);
}

sub install_replacing {
    my ($from, $to, $mode) = @_;

    chmod ($mode, $from) || die "Cannot set the mode of $from: $!\n";
    rename ($from, $to) || die "Cannot replace $to: $!\n";
}

### Subroutines: prompts.

sub read_line {
    my ($prompt) = @_;

    print $prompt;
    my $line = <STDIN>;
    die "\nEnd of input.\n" if (!defined ($line));
    chomp ($line);
    $line =~ s/\A\s+|\s+\z//g;
    return ($line);
}

sub get_arg {
    my ($arg_name, $default) = @_;

    return (shift (@args)) if (@args);
    my $arg = &read_line ("$arg_name" . (defined ($default) ? " [$default]" : '') . ": ");
    $arg = $default if ($arg eq '' && defined ($default));
    die "No $arg_name given.\n" if ($arg eq '');
    return ($arg);
}

sub no_more_args {
    die "Unexpected argument \"$args[0]\".\n" if (@args);
}

sub confirm {
    my ($question) = @_;

    return if ($opts{'y'});
    die "Stopped.\n" if (&read_line ("$question [y/n]: ") !~ /\Ay(?:es)?\z/i);
}

# A certificate's file name, without directory or suffix.
sub get_file_arg {
    my $file = &get_arg ('file');

    $file =~ s/\.(?:crt|csr|key)\z//;
    die "Invalid file name \"$file\".\n" if ($file !~ /\A[A-Za-z0-9][\w.-]{0,199}\z/a);
    die "\"$file\" is taken by a CA.\n" if (-e "$CA_ROOT/$file");
    return ($file);
}

### Subroutines: subject alternative names.

# Returns a name in the form an OpenSSL config wants: DNS:, IP: or email:.
sub typed_name {
    my ($name) = @_;

    $name =~ s/\A(?:DNS|IP|email)://i;
    if ($name =~ /\@/) {
	return ("email:$name") if ($name =~ $EMAIL);
    }
    elsif ($name =~ /:/) {
	return ("IP:$name") if (inet_pton (AF_INET6, $name));
    }
    elsif ($name =~ /\A[\d.]+\z/a) {
	return ("IP:$name") if (inet_pton (AF_INET, $name));
    }
    elsif (length ($name) <= 253 && $name =~ /\A(?:\*\.)?(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/) {
	return ("DNS:" . lc ($name));
    }
    die "\"$name\" is not a host name, an IP address or an email address.\n";
}

# For comparing names, since openssl prints IPv6 addresses its own way.
sub name_key {
    my ($name) = @_;

    return ('IP:' . unpack ('H*', inet_pton (AF_INET6, $1))) if ($name =~ /\AIP:(.*:.*)\z/);
    return (lc ($name));
}

sub unique_names {
    my %seen;
    return (grep { !$seen{&name_key ($_)}++ } @_);
}

# Returns the names for a new certificate: from the command line if there are
# any, otherwise prompted for. With @current, +name and -name change it.
sub get_names {
    my ($default, @current) = @_;
    my (@names, @words, $word);

    if (@args) {
	@words = splice (@args);
	if (grep { /\A[+-]/ } @words) {
	    die "Give either a full list of names, or only +name and -name.\n" if (grep { !/\A[+-]/ } @words);
	    die "There are no names to add to or remove from.\n" if (!@current);
	    @names = @current;
	    foreach $word (@words) {
		my ($sign, $name) = (substr ($word, 0, 1), &typed_name (substr ($word, 1)));
		if ($sign eq '+') {
		    push (@names, $name);
		}
		else {
		    my @kept = grep { &name_key ($_) ne &name_key ($name) } @names;
		    die "The certificate does not have the name $name.\n" if (@kept == @names);
		    @names = @kept;
		}
	    }
	}
	else {
	    @names = map { &typed_name ($_) } @words;
	}
    }
    elsif (@current) {
	@names = @current;
    }
    else {
	print "Enter each name (host name, IP address, or one email address). \".\" ends.\n";
	while (1) {
	    $word = &read_line ("name" . (!@names && defined ($default) ? " [$default]" : '') . ": ");
	    $word = $default if ($word eq '' && !@names && defined ($default));
	    next if (!defined ($word) || $word eq '');
	    last if ($word eq '.');
	    my $name = eval { &typed_name ($word) };
	    if (defined ($name)) {
		push (@names, $name);
	    }
	    else {
		print $@;
	    }
	}
    }
    @names = &unique_names (@names);
    die "A certificate needs at least one name.\n" if (!@names);
    my $emails = grep { /\Aemail:/ } @names;
    die "A certificate is for hosts or for an email address, not both.\n" if ($emails && $emails != @names);
    return (@names);
}

# The names in a certificate or request.
sub names_in {
    my ($type, $file) = @_;
    my $text = &capture ($OPENSSL, $type, '-in', $file, '-noout', '-text');

    return () if ($text !~ /X509v3 Subject Alternative Name:[^\n]*\n\s*([^\n]+)\n/);
    my @names = split (/,\s*/, $1);
    foreach (@names) {
	s/\AIP Address:/IP:/;
	die "$file has a name this script does not handle: $_\n" if (!/\A(?:DNS|IP|email):/);
    }
    return (map { &typed_name ($_) } @names);
}

### Subroutines: CAs.

# Reads one CA's config and returns everything about it. Its settings are its
# own, then the main config's.
sub load_ca {
    my ($name, $type) = @_;
    my (%ca, $field);

    if (!defined ($name)) {
	die "No " . ($type eq 'root' ? "root CA: use \"ca use\", -r or default-rootca" : "subordinate CA: use \"ca use\", -s or default-subca") . ".\n";
    }
    die "Invalid CA name \"$name\", expected a directory name.\n" if ($name !~ $CA_NAME);
    my $dir = "$CA_ROOT/$name";
    die "There is no CA directory $dir.\n" if (!-d $dir);
    die "$dir has no $CA_CONFIG_NAME. If it is a CA made by ca.pl 1.9 or earlier, run: ca.pl ca adopt $name\n" if (!-e "$dir/$CA_CONFIG_NAME");
    # This one cannot name programs, so its directory's owner may own it too --
    # but root should not be working on another user's CA (see become_ca_user).
    my $owner = (stat ($dir))[4];
    die "$dir belongs to another user. To work on it as root, set \"user:\" in $CA_ROOT/$CA_CONFIG_NAME.\n" if ($> == 0 && $owner != 0);
    %ca = &read_config ("$dir/$CA_CONFIG_NAME", \%SUB_FIELDS, $owner);
    die "$dir/$CA_CONFIG_NAME has no type.\n" if (!$ca{'type'});
    die "$dir/$CA_CONFIG_NAME has no parent.\n" if ($ca{'type'} eq 'sub' && !$ca{'parent'});
    die "$name is a " . ($ca{'type'} eq 'root' ? 'root' : 'subordinate') . " CA.\n" if ($type && $type ne $ca{'type'});
    foreach $field (keys (%CA_FIELDS)) {
	$ca{$field} //= $main{$field};
    }
    return (&ca_paths ($name, $dir, %ca));
}

sub ca_paths {
    my ($name, $dir, %ca) = @_;

    $ca{'crl-url'} =~ s/%c/$name/g if (defined ($ca{'crl-url'}));
    @ca{qw( name dir crt key db )} = ($name, $dir, "$dir/certs/$name.crt", "$dir/private/$name.key", "$dir/ca.db.index");
    $ca{'chain'} = "$dir/certs/$name-chain.pem";
    $ca{'crl-pem'} = "$dir/$name-crl.pem";
    $ca{'crl-der'} = "$dir/$name.crl";
    return (\%ca);
}

sub all_cas {
    my ($dh, @names);

    opendir ($dh, $CA_ROOT) || die "Cannot read $CA_ROOT: $!\n";
    @names = sort (grep { $_ =~ $CA_NAME && -e "$CA_ROOT/$_/$CA_CONFIG_NAME" } readdir ($dh));
    closedir ($dh);
    return (map { &load_ca ($_) } @names);
}

sub need_key {
    my ($ca) = @_;

    &need_ca_user;
    die "Only the owner of " . dirname ($ca->{'key'}) . " can use the key of $ca->{'name'}.\n" if (!-x dirname ($ca->{'key'}));
    die "The key of $ca->{'name'} is not at $ca->{'key'}. If it is kept offline, put it there, and remove it afterwards.\n" if (!-e $ca->{'key'});
}

# Backslash-quotes what is special in an OpenSSL config value.
sub quote {
    my ($value) = @_;

    $value =~ s/([\\'"`\$#;])/\\$1/g;
    return ($value);
}

# Writes the OpenSSL config for one operation and returns its path.
sub openssl_config {
    my (%arg) = @_; # ca, cn, email, names, crl_url, issuer_has_id, key_usage, subject
    my $ca = $arg{'ca'};
    my $subject = $arg{'subject'} // $ca;
    my (@lines, %count);

    push (@lines, "[ ca ]", "default_ca = this_ca", "[ this_ca ]",
	  "database = $ca->{'db'}",
	  "new_certs_dir = $ca->{'dir'}/certs",
	  "certificate = $ca->{'crt'}",
	  "private_key = $ca->{'key'}",
	  "serial = $ca->{'dir'}/ca.db.serial",
	  "crlnumber = $ca->{'dir'}/ca.db.crlnumber",
	  "default_md = $ca->{'digest'}",
	  "default_days = $ca->{'cert-days'}",
	  "default_crl_days = $ca->{'crl-days'}",
	  "unique_subject = no", "copy_extensions = none", "preserve = no",
	  "policy = any_subject", "crl_extensions = crl_ext",
	  "[ any_subject ]",
	  "countryName = optional", "stateOrProvinceName = optional", "localityName = optional",
	  "organizationName = optional", "organizationalUnitName = optional",
	  "commonName = supplied", "emailAddress = optional");

    push (@lines, "[ req ]", "prompt = no", "utf8 = yes", "string_mask = utf8only",
	  "default_md = $ca->{'digest'}", "distinguished_name = subject");
    push (@lines, "req_extensions = req_ext") if ($arg{'names'});
    push (@lines, "[ subject ]");
    foreach my $pair (@SUBJECT) {
	push (@lines, "$$pair[0] = " . &quote ($subject->{$$pair[1]})) if (defined ($subject->{$$pair[1]}));
    }
    push (@lines, "CN = " . &quote ($arg{'cn'} // 'unused'));
    push (@lines, "emailAddress = " . &quote ($arg{'email'})) if (defined ($arg{'email'}));

    my @authority = ("authorityKeyIdentifier = " . (($arg{'issuer_has_id'} // 1) ? 'keyid:always' : 'issuer:always'));
    my @crl = defined ($arg{'crl_url'}) ? ("crlDistributionPoints = URI:" . &quote ($arg{'crl_url'})) : ();
    my @names = $arg{'names'} ? ("subjectAltName = \@names") : ();

    push (@lines, "[ rootca_ext ]", "basicConstraints = critical,CA:TRUE",
	  "keyUsage = critical,keyCertSign,cRLSign", "subjectKeyIdentifier = hash");
    push (@lines, "[ subca_ext ]", "basicConstraints = critical,CA:TRUE,pathlen:0",
	  "keyUsage = critical,keyCertSign,cRLSign", "subjectKeyIdentifier = hash", @authority, @crl);
    push (@lines, "[ host_ext ]", "basicConstraints = critical,CA:FALSE",
	  "keyUsage = critical," . ($arg{'key_usage'} // 'digitalSignature'),
	  "extendedKeyUsage = serverAuth,clientAuth", "subjectKeyIdentifier = hash", @authority, @names, @crl);
    push (@lines, "[ email_ext ]", "basicConstraints = critical,CA:FALSE",
	  "keyUsage = critical," . ($arg{'key_usage'} // 'digitalSignature'),
	  "extendedKeyUsage = clientAuth,emailProtection", "subjectKeyIdentifier = hash", @authority, @names, @crl);
    push (@lines, "[ crl_ext ]", @authority);

    if ($arg{'names'}) {
	push (@lines, "[ req_ext ]", @names, "[ names ]");
	foreach my $name (@{$arg{'names'}}) {
	    my ($type, $value) = split (/:/, $name, 2);
	    push (@lines, "$type." . ++$count{$type} . " = " . &quote ($value));
	}
    }

    my $file = &work_dir . "/openssl.cnf";
    &write_file ($file, 0600, map { "$_\n" } @lines);
    return ($file);
}

sub has_key_id {
    my ($crt) = @_;
    return (&capture ($OPENSSL, 'x509', '-in', $crt, '-noout', '-text') =~ /X509v3 Subject Key Identifier/ ? 1 : 0);
}

# Whether a subordinate CA has been revoked, according to its root's database.
sub is_revoked {
    my ($ca) = @_;
    my $root = &load_ca ($ca->{'parent'}, 'root');
    my $serial = &serial_of ($ca->{'crt'});

    return (scalar (grep { $_->{'status'} eq 'revoked' && &normal_serial ($_->{'serial'}) eq $serial } &read_db ($root)));
}

# What must be true before a CA issues a certificate. Whatever would make the
# certificate fail to verify is better found before it is in the database.
sub need_issuer {
    my ($ca) = @_;
    my $root = &load_ca ($ca->{'parent'}, 'root');

    &run_quiet (&verify_command ($root->{'crt'}), $ca->{'crt'});
    die "$ca->{'name'} has been revoked, so it cannot issue certificates.\n" if (&is_revoked ($ca));
    &need_key ($ca);
}

# Dies unless a request has a key of a kind this script would make, or a
# stronger one. Returns whether it is an ECDSA key.
sub check_request_key {
    my ($csr) = @_;
    my $text = &capture ($OPENSSL, 'req', '-in', $csr, '-noout', '-text');
    my ($algorithm) = ($text =~ /Public Key Algorithm: (\S+)/);
    my ($bits) = ($text =~ /Public-Key: \((\d+) bit/);
    my ($exponent) = ($text =~ /Exponent: (\d+)/);
    my ($curve) = ($text =~ /ASN1 OID: (\S+)/);

    $algorithm //= 'unknown';
    if ($algorithm eq 'rsaEncryption') {
	die "$csr has a weak RSA key (" . ($bits // 'unknown') . " bits, exponent " . ($exponent // 'unknown') . "); 2048 bits and 65537 are the least accepted.\n"
	    if (!$bits || $bits < 2048 || !$exponent || $exponent < 65537);
	return (0);
    }
    die "$csr has a key of type $algorithm" . (defined ($curve) ? " ($curve)" : '') . "; only RSA, and ECDSA with prime256v1, secp384r1 or secp521r1, are accepted.\n"
	if ($algorithm ne 'id-ecPublicKey' || ($curve // '') !~ /\A(?:prime256v1|secp384r1|secp521r1)\z/);
    return (1);
}

# Creates a key. openssl prompts for the passphrase, so it never passes
# through this script.
sub create_key {
    my ($key_type, $file) = @_;
    my ($algorithm, $size) = split (/:/, $key_type);
    my @options = $algorithm eq 'rsa' ? ('-algorithm', 'RSA', '-pkeyopt', "rsa_keygen_bits:$size") :
	('-algorithm', 'EC', '-pkeyopt', "ec_paramgen_curve:$size", '-pkeyopt', 'ec_param_enc:named_curve');

    print "Creating a key ($key_type). Choose its passphrase.\n";
    &run ($OPENSSL, 'genpkey', @options, '-aes256', '-out', $file);
    die "openssl did not write a key.\n" if (!-s $file);
}

# Signs a request with a CA's key and returns the path of the new certificate,
# in the work directory. openssl has also filed it in the CA's database and as
# certs/<serial>.pem.
sub ca_sign {
    my ($ca, $csr, $extensions, $days, %config) = @_;
    my $new = &work_dir . "/new.crt";
    my $serial = &capture ($OPENSSL, 'rand', '-hex', '16');

    &need_key ($ca);
    chomp ($serial);
    die "openssl did not give a random serial number.\n" if ($serial !~ /\A[0-9a-f]{32}\z/);
    substr ($serial, 0, 1) = (hex (substr ($serial, 0, 1)) & 3) + 4; # Positive, and always 16 bytes.
    &write_file ("$ca->{'dir'}/ca.db.serial", 0644, uc ($serial) . "\n");
    # This file overrides the config. "yes", the old default, refuses a new
    # certificate until the one it replaces has been revoked.
    &write_file ("$ca->{'db'}.attr", 0644, "unique_subject = no\n");

    print "Signing with $ca->{'name'}.\n";
    &run ($OPENSSL, 'ca', '-batch', '-notext', '-config', &openssl_config ('ca', $ca, %config),
	  '-extensions', $extensions, '-days', $days, '-in', $csr, '-out', $new);
    &fix_modes ($ca);
    die "openssl did not write a certificate.\n" if (!-s $new);
    return ($new);
}

# Runs what follows ca_sign. If that fails, the certificate exists all the
# same, in the database and as certs/<serial>.pem, so says which it is.
sub finish_issue {
    my ($ca, $new, $undo, $steps) = @_;

    return if (eval { $steps->(); 1 });
    my $error = $@;
    my $serial = eval { &db_entry ($ca, $new)->{'serial'} } // 'unknown';
    die $error . "The certificate was issued but not installed. It is $ca->{'dir'}/certs/$serial.pem, and is valid until revoked:\n    $undo $serial\n";
}

# openssl rewrites the database under our umask; it holds nothing secret, and
# list and notify may be run by another user.
sub fix_modes {
    my ($ca) = @_;

    my ($dir, $dh);

    foreach $dir ($ca->{'dir'}, "$ca->{'dir'}/certs") {
	opendir ($dh, $dir) || die "Cannot read $dir: $!\n";
	foreach (grep { /\Aca\.db\.|\.pem\z/ } readdir ($dh)) {
	    chmod (0644, "$dir/$_") if (-O "$dir/$_" && -f _ && ((stat (_))[2] & 07777) == 0600);
	}
	closedir ($dh);
    }
}

# Days a new certificate can have without outliving its issuer.
sub limit_days {
    my ($days, $ca) = @_;
    my $left = int ((&expiry ('x509', $ca->{'crt'}) - time ()) / $DAY);

    die "$ca->{'name'} has expired.\n" if ($left < 1);
    if ($days > $left) {
	print "$ca->{'name'} expires in $left days, so the certificate will too.\n";
	return ($left);
    }
    return ($days);
}

sub generate_crl {
    my ($ca) = @_;
    my $pem = &work_dir . "/crl.pem";
    my $der = &work_dir . "/crl.der";

    &need_key ($ca);
    print "Generating the revocation list of $ca->{'name'}.\n";
    &write_file ("$ca->{'dir'}/ca.db.crlnumber", 0644, "01\n") if (!-e "$ca->{'dir'}/ca.db.crlnumber");
    &run ($OPENSSL, 'ca', '-gencrl', '-config', &openssl_config ('ca', $ca, 'issuer_has_id', &has_key_id ($ca->{'crt'})), '-out', $pem);
    &fix_modes ($ca);
    &run ($OPENSSL, 'crl', '-in', $pem, '-outform', 'DER', '-out', $der);
    my $expires = &date (&expiry ('crl', $pem));
    &install_replacing ($pem, $ca->{'crl-pem'}, 0644);
    &install_replacing ($der, $ca->{'crl-der'}, 0644);
    print "Wrote " . basename ($ca->{'crl-pem'}) . " and " . basename ($ca->{'crl-der'}) . ", good until $expires.\n";
}

# Takes [CA, file] pairs. Whoever publishes may be able to read files that the
# CAs' owner cannot, so a link in a CA's directory must not decide what is
# sent. Copies each file after checking the one it has open, and sends the
# copies.
sub publish {
    my (@copies);

    die "Set publish-dest in the config first.\n" if (!$main{'publish-dest'});
    $publish_dir = tempdir ('ca.XXXXXXXXXX', DIR => '/tmp');
    foreach (@_) {
	my ($ca, $file) = @$_;
	my $owner = (lstat ($ca->{'dir'}))[4];
	my ($fh, $content);

	sysopen ($fh, $file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK) || die "Cannot open $file: $!\n";
	my @stat = stat ($fh);
	die "$file is not a plain file owned by the owner of $ca->{'dir'}; not publishing it.\n" if (!-f _ || $stat[4] != $owner);
	{ local $/; $content = <$fh> // ''; }
	close ($fh);
	push (@copies, "$publish_dir/" . basename ($file));
	&write_file ($copies[-1], 0644, $content);
    }
    &run ($main{'scp'}, '-P', $main{'publish-port'}, @copies, "$main{'publish-dest'}/");
    print "Published " . join (', ', map { basename ($_) } @copies) . " to $main{'publish-dest'}.\n";
}

# Creates the directory for a new CA, complete, under a temporary name.
sub new_ca_tree {
    my ($name, $type, $parent) = @_;
    my $dir = "$CA_ROOT/$name";
    my $tree = &work_dir . "/tree";
    my ($dh);

    if (-e $dir) {
	opendir ($dh, $dir) || die "Cannot read $dir: $!\n";
	die "$dir already exists and is not empty. Nothing was changed. Use another name, or move it away.\n" if (grep { $_ ne '.' && $_ ne '..' } readdir ($dh));
	closedir ($dh);
    }
    foreach (['', 0755], ['/certs', 0755], ['/private', 0700]) {
	mkdir ("$tree$$_[0]") || die "Cannot create $tree$$_[0]: $!\n";
	chmod ($$_[1], "$tree$$_[0]") || die "Cannot set the mode of $tree$$_[0]: $!\n";
    }
    &write_file ("$tree/ca.db.index", 0644);
    &write_file ("$tree/ca.db.index.attr", 0644, "unique_subject = no\n");
    &write_file ("$tree/ca.db.crlnumber", 0644, "01\n");
    my %ca = map { $_ => $main{$_} } keys (%CA_FIELDS);
    return (&ca_paths ($name, $tree, %ca));
}

sub finish_ca {
    my ($tree, $type, $parent) = @_;
    my $name = $tree->{'name'};

    &write_file ("$tree->{'dir'}/$CA_CONFIG_NAME", 0644, &ca_config_lines ($name, $type, $parent, $tree->{'crl-url'}));
    rename ($tree->{'dir'}, "$CA_ROOT/$name") || die "Cannot create $CA_ROOT/$name: $!\n";
    print "Created $CA_ROOT/$name.\n";
    my $ca = &load_ca ($name, $type);
    eval { &generate_crl ($ca); };
    print STDERR "$@The CA is complete, but has no revocation list yet. Run: ca.pl " . ($type eq 'root' ? "-r $name crl-root" : "-s $name crl") . "\n" if ($@);
}

sub ca_config_lines {
    my ($name, $type, $parent, $crl_url) = @_;

    return ("# $name. Settings here override those in ../$CA_CONFIG_NAME for this CA.\n",
	    "type: $type\n",
	    ($parent ? "parent: $parent\n" : ()),
	    ($crl_url ? ("# Where this CA's revocation list is, written into what it issues.\n", "crl-url: $crl_url\n") : ()));
}

### Subroutines: dates and the certificate database.

sub date {
    return (POSIX::strftime ('%Y-%m-%d', gmtime ($_[0])));
}

# When a certificate or CRL expires.
sub expiry {
    my ($type, $file) = @_;
    my $output = &capture ($OPENSSL, $type, '-in', $file, '-noout', $type eq 'crl' ? '-nextupdate' : '-enddate');
    my %month;

    @month{qw( Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec )} = (0 .. 11);
    die "Cannot read the expiration date of $file.\n" if ($output !~ /=(\w{3})\s+(\d+) (\d\d):(\d\d):(\d\d) (\d{4}) GMT/ || !defined ($month{$1}));
    return (timegm ($5, $4, $3, $2, $month{$1}, $6));
}

sub serial_of {
    my ($crt) = @_;
    my $output = &capture ($OPENSSL, 'x509', '-in', $crt, '-noout', '-serial');

    die "Cannot read the serial number of $crt.\n" if ($output !~ /serial=([0-9A-Fa-f]+)/);
    return (&normal_serial ($1));
}

sub normal_serial {
    my ($serial) = @_;

    $serial = uc ($serial);
    $serial =~ s/\A0+(?=.)//;
    return ($serial);
}

# Returns the database as a list of hashes.
sub read_db {
    my ($ca) = @_;
    my ($fh, @entries);

    open ($fh, '<', $ca->{'db'}) || die "Cannot open $ca->{'db'}: $!\n";
    while (<$fh>) {
	chomp;
	next if ($_ eq '');
	my ($status, $expires, $revoked, $serial, undef, $subject) = split (/\t/, $_, -1);
	die "$ca->{'db'} line $. is not in the expected form.\n" if (!defined ($subject) || $expires !~ /\A(\d\d|\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z\z/);
	my $year = length ($1) == 4 ? $1 : $1 < 50 ? 2000 + $1 : 1900 + $1;
	my $time = timegm ($6, $5, $4, $3, $2 - 1, $year);
	push (@entries, {'status', ($status eq 'R' ? 'revoked' : $time <= time () ? 'expired' : 'valid'),
			 'expires', $time, 'serial', $serial, 'subject', $subject});
    }
    close ($fh);
    # A valid certificate with a later one for the same subject.
    my %latest;
    foreach (grep { $_->{'status'} ne 'revoked' } @entries) {
	$latest{$_->{'subject'}} = $_;
    }
    foreach (grep { $_->{'status'} ne 'revoked' } @entries) {
	$_->{'replaced'} = 1 if ($latest{$_->{'subject'}} != $_);
    }
    return (@entries);
}

# The entry for certs/<file>.crt.
sub db_entry {
    my ($ca, $crt) = @_;
    my $serial = &serial_of ($crt);
    my ($entry) = grep { &normal_serial ($_->{'serial'}) eq $serial } &read_db ($ca);

    die "$crt is not in the database of $ca->{'name'}.\n" if (!$entry);
    return ($entry);
}

sub list_certs {
    my ($ca, $type) = @_;
    my $soon = time () + $main{'notify-days'} * $DAY;
    my $shown = 0;

    die "Invalid list type \"$type\", expected " . join (', ', @LIST_TYPES) . ".\n" if (!grep { $_ eq $type } @LIST_TYPES);
    foreach my $entry (&read_db ($ca)) {
	next if ($type eq 'expiring' && ($entry->{'status'} ne 'valid' || $entry->{'expires'} > $soon));
	next if ($type ne 'all' && $type ne 'expiring' && $entry->{'status'} ne $type);
	printf "%-8s %s  %s%s\n    %s\n", $entry->{'status'}, &date ($entry->{'expires'}), $entry->{'serial'},
	    ($entry->{'replaced'} && $entry->{'status'} eq 'valid' ? '  (replaced)' : ''), $entry->{'subject'};
	$shown++;
    }
    print "No " . ($type eq 'all' ? '' : "$type ") . "certificates in $ca->{'name'}.\n" if (!$shown);
}

### Subroutines: commands.

sub execute_command {
    my $command = &get_arg ('command', 'cert');

    if ($command eq '.') {
	print "$VERSION\n";
    }
    elsif ($command eq '?' || $command eq 'help' || $command eq 'h') {
	&print_help;
    }
    elsif ($command eq 'ca') {
	&execute_ca_command;
    }
    elsif ($command eq 'cert') {
	&execute_cert_command;
    }
    elsif ($command eq 'list') {
	&cert_list (&load_ca ($subca, 'sub'));
    }
    elsif ($command eq 'crl') {
	my $all = &get_all_arg;
	&lock_cas;
	&generate_crls ($all ? &all_cas : &load_ca ($subca, 'sub'));
    }
    elsif ($command eq 'crl-root') {
	&no_more_args;
	&lock_cas;
	&generate_crl (&load_ca ($rootca, 'root'));
    }
    elsif ($command eq 'crl-dist') {
	my $all = &get_all_arg;
	my @cas = $all ? &all_cas : (&load_ca ($rootca, 'root'), &load_ca ($subca, 'sub'));
	foreach (@cas) {
	    die "The revocation list of $_->{'name'} has expired; generate it first.\n" if (-e $_->{'crl-pem'} && &expiry ('crl', $_->{'crl-pem'}) <= time ());
	}
	&publish (map { ([$_, $_->{'crl-pem'}], [$_, $_->{'crl-der'}]) } @cas);
    }
    elsif ($command eq 'notify') {
	&no_more_args;
	&send_notifications;
    }
    else {
	die "Invalid command \"$command\". Enter \"?\" for a list of commands.\n";
    }
}

sub get_all_arg {
    return (0) if (!@args);
    my $arg = shift (@args);
    die "Expected \"all\" or nothing, not \"$arg\".\n" if ($arg ne 'all');
    &no_more_args;
    return (1);
}

# One CA's failure (a mistyped passphrase, an offline key) does not stop the
# others.
sub generate_crls {
    my (@cas) = @_;
    my @failed;

    foreach my $ca (@cas) {
	eval { &generate_crl ($ca); };
	if ($@) {
	    print STDERR $@;
	    push (@failed, $ca->{'name'});
	}
    }
    die "No new revocation list for: " . join (', ', @failed) . ".\n" if (@failed);
}

sub execute_ca_command {
    my $subcommand = &get_arg ('subcommand', 'show');

    if ($subcommand eq 'create-rootca') {
	&create_rootca;
    }
    elsif ($subcommand eq 'create-subca') {
	&create_subca;
    }
    elsif ($subcommand eq 'adopt') {
	&adopt_ca;
    }
    elsif ($subcommand eq 'list') {
	my $type = @args ? shift (@args) : 'all';
	&no_more_args;
	&list_certs (&load_ca ($rootca, 'root'), $type);
    }
    elsif ($subcommand eq 'publish') {
	&no_more_args;
	my ($root, $sub) = (&load_ca ($rootca, 'root'), &load_ca ($subca, 'sub'));
	&publish ([$root, $root->{'crt'}], [$sub, $sub->{'crt'}], [$sub, $sub->{'chain'}]);
    }
    elsif ($subcommand eq 'revoke-subca') {
	&revoke_subca;
    }
    elsif ($subcommand eq 'use') {
	&use_cas;
    }
    elsif ($subcommand eq 'show') {
	&no_more_args;
	foreach my $ca (&all_cas) {
	    printf "%-20s %-12s %s %s%s\n", $ca->{'name'}, ($ca->{'type'} eq 'root' ? 'root' : "by $ca->{'parent'}"),
		($ca->{'type'} eq 'sub' && &is_revoked ($ca) ? 'REVOKED, expires' : 'expires'),
		&date (&expiry ('x509', $ca->{'crt'})), (-e $ca->{'crl-pem'} ? ', CRL ' . &date (&expiry ('crl', $ca->{'crl-pem'})) : ', no CRL');
	}
    }
    else {
	die "Invalid ca command \"$subcommand\". Enter \"?\" for a list of ca commands.\n";
    }
}

# Selects a root and a subordinate CA for the commands that follow. Given only
# a subordinate CA, takes the root that signed it; given only a root, takes its
# subordinate CA if it has just one. Changes nothing unless both are good.
sub use_cas {
    die "\"ca use\" works at the CA prompt. On the command line, use -r and -s.\n" if (@ARGV);
    my $name = &get_arg ('CA');
    my ($root, $sub);

    if (@args) {
	$root = &load_ca ($name, 'root');
	$sub = &load_ca (shift (@args), 'sub');
	&no_more_args;
	die "$sub->{'name'} was signed by $sub->{'parent'}, not $root->{'name'}.\n" if ($sub->{'parent'} ne $root->{'name'});
    }
    else {
	my $ca = &load_ca ($name);
	if ($ca->{'type'} eq 'sub') {
	    ($root, $sub) = (&load_ca ($ca->{'parent'}, 'root'), $ca);
	}
	else {
	    my @subs = grep { $_->{'type'} eq 'sub' && $_->{'parent'} eq $name } &all_cas;
	    die "$name has more than one subordinate CA; give one too: " . join (', ', map { $_->{'name'} } @subs) . ".\n" if (@subs > 1);
	    ($root, $sub) = ($ca, $subs[0]);
	}
    }
    $rootca = $root->{'name'};
    $subca = $sub ? $sub->{'name'} : undef;
    print "Using root CA $rootca and " . ($sub ? "subordinate CA $subca" : "no subordinate CA, since it has none") . ".\n";
}

sub get_ca_cn {
    my ($name) = @_;
    my $default = (defined ($main{'organization'}) ? "$main{'organization'} " : '') . $name;
    my $cn = $opts{'n'} // &get_arg ('Common Name', substr ($default, 0, 64));

    &no_more_args;
    die "The Common Name must be 1 to 64 printable characters.\n" if ($cn !~ $TEXT || length ($cn) > 64);
    return ($cn);
}

sub create_rootca {
    die "No name for the root CA: use -r or set default-rootca.\n" if (!defined ($rootca));
    &lock_cas;
    my $tree = &new_ca_tree ($rootca);
    my $cn = &get_ca_cn ($rootca);

    print "Creating root CA $rootca, \"$cn\".\n";
    &create_key ($opts{'k'} // $main{'rootca-key'}, $tree->{'key'});
    print "Signing it with its own key.\n";
    &run ($OPENSSL, 'req', '-new', '-x509', '-config', &openssl_config ('ca', $tree, 'cn', $cn),
	  '-extensions', 'rootca_ext', "-$main{'digest'}", '-days', $opts{'d'} // $main{'rootca-days'},
	  '-key', $tree->{'key'}, '-out', $tree->{'crt'});
    chmod (0644, $tree->{'crt'});
    &run_quiet (&verify_command ($tree->{'crt'}), $tree->{'crt'});
    &finish_ca ($tree, 'root');
}

sub create_subca {
    die "No name for the subordinate CA: use -s or set default-subca.\n" if (!defined ($subca));
    my $root = &load_ca ($rootca, 'root');
    &need_key ($root);
    &lock_cas;
    my $tree = &new_ca_tree ($subca);
    my $cn = &get_ca_cn ($subca);
    my $days = &limit_days ($opts{'d'} // $main{'subca-days'}, $root);
    my $csr = "$tree->{'dir'}/certs/$subca.csr";

    print "Creating subordinate CA $subca, \"$cn\", signed by $rootca.\n";
    &create_key ($opts{'k'} // $main{'subca-key'}, $tree->{'key'});
    print "Creating the request.\n";
    &run ($OPENSSL, 'req', '-new', '-config', &openssl_config ('ca', $tree, 'cn', $cn), '-key', $tree->{'key'}, '-out', $csr);
    my $new = &ca_sign ($root, $csr, 'subca_ext', $days, 'crl_url', $root->{'crl-url'}, 'issuer_has_id', &has_key_id ($root->{'crt'}));
    &finish_issue ($root, $new, "ca.pl -r $rootca ca revoke-subca", sub {
	&run_quiet (&verify_command ($root->{'crt'}), $new);
	chmod (0644, $csr);
	&write_file ($tree->{'chain'}, 0644, &pem ($new), &pem ($root->{'crt'}));
	&write_file ($tree->{'crt'}, 0644, &read_file ($new));
	&finish_ca ($tree, 'sub', $rootca);
    });
}

# Shows a command's output only if it fails.
sub run_quiet {
    my (@command) = @_;
    my $output = eval { &capture (@command) };

    if (!defined ($output)) {
	my $error = $@;
	system { $command[0] } @command;
	die $error;
    }
}

# A certificate without the text openssl may put before it.
sub pem {
    my ($crt) = @_;
    return (&capture ($OPENSSL, 'x509', '-in', $crt));
}

# Writes ca.conf and the chain for a CA made by an earlier version. Changes
# none of its other files.
sub adopt_ca {
    my $name = &get_arg ('CA directory name');
    &no_more_args;
    die "Invalid CA directory name \"$name\".\n" if ($name !~ $CA_NAME);
    my $dir = "$CA_ROOT/$name";
    my $ca = &ca_paths ($name, $dir);

    foreach ($ca->{'crt'}, $ca->{'db'}) {
	die "$name does not look like a CA: there is no $_.\n" if (!-e $_);
    }
    if (-e "$dir/$CA_CONFIG_NAME") {
	my $known = &load_ca ($name);
	die "$name is already adopted: $dir/$CA_CONFIG_NAME says it is " . ($known->{'type'} eq 'root' ? 'a root CA' : "a subordinate CA signed by $known->{'parent'}") .
	    ".\nIf that is wrong, delete that file and adopt $name again.\n";
    }
    &lock_cas;

    my ($type, $parent, $root);
    if (&is_issued_by ($ca->{'crt'}, $ca->{'crt'})) {
	$type = 'root';
    }
    else {
	$type = 'sub';
	($root) = grep { $_->{'type'} eq 'root' && &is_issued_by ($ca->{'crt'}, $_->{'crt'}) } &all_cas;
	die "$name was not signed by any root CA here. Adopt its root CA first.\n" if (!$root);
	$parent = $root->{'name'};
    }

    # The CRL address this CA has been putting in certificates, from the last
    # one it issued.
    my ($crl_url, $entry);
    foreach $entry (reverse (&read_db ($ca))) {
	next if (!-e "$dir/certs/$entry->{'serial'}.pem");
	($crl_url) = (&capture ($OPENSSL, 'x509', '-in', "$dir/certs/$entry->{'serial'}.pem", '-noout', '-text') =~ /CRL Distribution Points:.*?URI:(\S+)/s);
	last;
    }
    undef $crl_url if (defined ($crl_url) && $crl_url !~ $URL);

    &write_file ($ca->{'chain'}, 0644, &pem ($ca->{'crt'}), &pem ($root->{'crt'})) if ($type eq 'sub' && !-e $ca->{'chain'});
    &write_file ("$dir/$CA_CONFIG_NAME", 0644, &ca_config_lines ($name, $type, $parent, $crl_url));
    print "Adopted $name, " . ($type eq 'root' ? 'a root CA' : "signed by $parent") . ".\n";
    print "Its certificates give the revocation list address " . ($crl_url // '(none found; the main config\'s will be used)') . ".\n";
}

sub is_issued_by {
    my ($crt, $ca_crt) = @_;

    open (my $saved, '>&', \*STDERR) || die "Cannot save STDERR: $!\n";
    open (STDERR, '>', '/dev/null') || die "Cannot open /dev/null: $!\n";
    # An expired certificate was still issued by its CA, so verify as of a
    # time before either expired.
    my $output = eval {
	my ($time) = sort { $a <=> $b } (&expiry ('x509', $crt), &expiry ('x509', $ca_crt));
	&capture (&verify_command ($ca_crt), '-attime', $time - 1, $crt);
    };
    open (STDERR, '>&', $saved) || die "Cannot restore STDERR.\n";
    return (defined ($output) && $output =~ /: OK$/m);
}

sub revoke_subca {
    my $name = &get_arg ('subordinate CA');
    &no_more_args;
    my ($root, $entry);

    # By serial number, for one that was signed but never installed.
    if ($name =~ /\A[0-9A-F]+\z/i && !-e "$CA_ROOT/$name") {
	$root = &load_ca ($rootca, 'root');
	($entry) = grep { &normal_serial ($_->{'serial'}) eq &normal_serial ($name) } &read_db ($root);
	die "$rootca has issued no certificate with serial number $name.\n" if (!$entry);
	print "Serial number $entry->{'serial'}: $entry->{'subject'}\n";
    }
    else {
	my $ca = &load_ca ($name, 'sub');
	$root = &load_ca ($ca->{'parent'}, 'root');
	$entry = &db_entry ($root, $ca->{'crt'});
    }
    die "$name is already revoked.\n" if ($entry->{'status'} eq 'revoked');
    &confirm ("Revoke $name? Every certificate it issued stops being valid, and this cannot be undone.");
    &lock_cas;
    &revoke_serial ($root, $entry->{'serial'}, 'cessationOfOperation');
    print "Now run: ca.pl -r $root->{'name'} crl-root, then crl-dist.\n";
}

sub revoke_serial {
    my ($ca, $serial, $reason) = @_;

    &need_key ($ca);
    &run ($OPENSSL, 'ca', '-config', &openssl_config ('ca', $ca), '-revoke', "$ca->{'dir'}/certs/$serial.pem", '-crl_reason', $reason);
    &fix_modes ($ca);
}

sub execute_cert_command {
    my $subcommand = &get_arg ('subcommand', 'renew');
    my %commands = ('list', \&cert_list, 'create', \&cert_create, 'sign', \&cert_sign, 'renew', \&cert_renew, 'move', \&cert_move,
		    'revoke', \&cert_revoke, 'revoke-old', \&cert_revoke_old, 'export', \&cert_export,
		    'fingerprint', \&cert_fingerprint, 'show', \&cert_show, 'verify', \&cert_verify,
		    'decrypt', sub { &cert_export (@_, 'key') }, 'sslwrap', sub { &cert_export (@_, 'stunnel') });

    die "Invalid cert command \"$subcommand\". Enter \"?\" for a list of cert commands.\n" if (!$commands{$subcommand});
    my $ca = &load_ca ($subca, 'sub');
    if ($subcommand eq 'list') {
	&cert_list ($ca);
	return;
    }
    my $file = &get_file_arg;
    $commands{$subcommand}->($ca, $file);
}

sub cert_list {
    my ($ca) = @_;
    my $type = @args ? shift (@args) : 'all';

    &no_more_args;
    &list_certs ($ca, $type);
}

sub cert_path {
    my ($ca, $file, $suffix) = @_;
    return ("$ca->{'dir'}/" . ($suffix eq 'key' ? 'private' : 'certs') . "/$file.$suffix");
}

sub need_cert {
    my ($ca, $file) = @_;
    my $crt = &cert_path ($ca, $file, 'crt');

    die "$ca->{'name'} has no certificate $file.\n" if (!-e $crt);
    return ($crt);
}

# As need_cert, but also accepts a serial number, with or without .pem, so that
# certificates since renewed can be examined. A certificate's own name comes
# first.
sub find_cert {
    my ($ca, $file) = @_;
    my $crt = &cert_path ($ca, $file, 'crt');

    return ($crt) if (-e $crt);
    if ($file =~ /\A([0-9A-F]+)(?:\.pem)?\z/i) {
	my $serial = &normal_serial ($1);
	my ($entry) = grep { &normal_serial ($_->{'serial'}) eq $serial } &read_db ($ca);
	die "$ca->{'name'} has no certificate named $file, and none with serial number $1.\n" if (!$entry);
	my $pem = "$ca->{'dir'}/certs/$entry->{'serial'}.pem";
	die "$pem is missing.\n" if (!-e $pem);
	print "Serial number $entry->{'serial'}: $entry->{'subject'}\n";
	return ($pem);
    }
    return (&need_cert ($ca, $file));
}

sub cert_create {
    my ($ca, $file) = @_;

    foreach ('key', 'csr', 'crt') {
	my $path = &cert_path ($ca, $file, $_);
	die "$path already exists. Nothing was changed. Use sign, renew, or another file name.\n" if (-e $path);
    }
    &need_issuer ($ca);
    my @names = &get_names ($file =~ /\./ ? $file : undef);
    &lock_cas;
    &install_pending (&create_request ($ca, $file, \@names, 1));
    &issue ($ca, $file, \@names);
}

# Puts files from the work directory in place. Whatever they replace is kept,
# under a name with the date.
sub install_pending {
    foreach (@_) {
	my ($from, $to, $mode) = @$_;
	if (-e $to) {
	    my $old = "$to." . POSIX::strftime ('%Y%m%d%H%M%S', gmtime);
	    rename ($to, $old) || die "Cannot rename $to: $!\n";
	    print "Kept the old one as $old.\n";
	}
	&install_new ($from, $to, $mode);
    }
}

# Creates a request, and a key if asked, in the work directory. Returns them
# in the form install_pending takes, the request last.
sub create_request {
    my ($ca, $file, $names, $new_key, $cn, $email) = @_;
    my ($key, $csr) = (&cert_path ($ca, $file, 'key'), &cert_path ($ca, $file, 'csr'));
    my ($work_key, $work_csr) = (&work_dir . "/new.key", &work_dir . "/new.csr");

    my ($first) = ($$names[0] =~ /\A\w+:(.*)\z/);
    $cn = $opts{'n'} // $cn // $first;
    die "\"$cn\" is too long for a Common Name; give one with -n.\n" if (length ($cn) > 64);
    $email = $opts{'m'} // $email // ($$names[0] =~ /\Aemail:(.*)/ ? $1 : $ca->{'contact'});
    undef $email if (defined ($email) && $email eq ''); # The old certificate had none.

    &create_key ($opts{'k'} // $ca->{'cert-key'}, $work_key) if ($new_key);
    print "Creating the request.\n";
    &run ($OPENSSL, 'req', '-new', '-config', &openssl_config ('ca', $ca, 'cn', $cn, 'email', $email, 'names', $names),
	  '-key', $new_key ? $work_key : $key, '-out', $work_csr);
    return (($new_key ? [$work_key, $key, 0400] : ()), [$work_csr, $csr, 0644]);
}

# Signs certs/<file>.csr, or the request in @pending, and puts the certificate
# in place, with anything else in @pending, so that a failure leaves the
# present key, request and certificate matching.
sub issue {
    my ($ca, $file, $names, @pending) = @_;
    my ($csr, $crt) = (&cert_path ($ca, $file, 'csr'), &cert_path ($ca, $file, 'crt'));
    $csr = $pending[-1][0] if (@pending);
    my $is_email = ($$names[0] =~ /\Aemail:/);
    my $is_ec = &check_request_key ($csr);
    my $days = &limit_days ($opts{'d'} // $ca->{'cert-days'}, $ca);

    print "Apple devices refuse server certificates longer than $MAX_APPLE_DAYS days.\n" if (!$is_email && $days > $MAX_APPLE_DAYS);
    print ucfirst ($is_email ? 'email' : 'host') . " certificate $file, $days days, for:\n", map { "    $_\n" } @$names;
    my $new = eval {
	&confirm ("Sign it with $ca->{'name'}?");
	&ca_sign ($ca, $csr, $is_email ? 'email_ext' : 'host_ext', $days, 'names', $names, 'crl_url', $ca->{'crl-url'},
		  'issuer_has_id', &has_key_id ($ca->{'crt'}),
		  'key_usage', $is_ec ? ($is_email ? 'digitalSignature,keyAgreement' : 'digitalSignature') : 'digitalSignature,keyEncipherment');
    };
    if (!defined ($new)) {
	die "$@$file was not signed" . (-e $crt ? "; its present certificate is unchanged" : ". Its key and request are kept; to try again: ca.pl -s $ca->{'name'} cert sign $file") . ".\n";
    }
    &finish_issue ($ca, $new, "ca.pl -s $ca->{'name'} cert revoke-old $file", sub {
	my $root = &load_ca ($ca->{'parent'}, 'root');
	&run_quiet (&verify_command ($root->{'crt'}), '-untrusted', $ca->{'crt'}, '-purpose', $is_email ? 'smimesign' : 'sslserver', $new);
	my $expires = &date (&expiry ('x509', $new));
	&install_pending (@pending);
	&install_replacing ($new, $crt, 0644);
	print "Wrote $crt, good until $expires.\n";
    });
}

# -k is for a new key, which renew and move make only with -K.
sub check_key_options {
    die "-k needs -K here: the certificate keeps its present key unless you ask for a new one.\n" if (defined ($opts{'k'}) && !$opts{'K'});
}

# A certificate may have been revoked because its key was stolen.
sub check_not_revoked {
    my ($file, $entry) = @_;
    die "$file has been revoked, so it can be renewed only with a new key; use -K.\n" if ($entry->{'status'} eq 'revoked' && !$opts{'K'});
}

# The common name and email address in a certificate's subject, the latter
# empty if it has none. Not from the database, where each openssl escapes
# characters in its own way and a / is ambiguous.
sub subject_of {
    my ($crt) = @_;
    my $subject = &capture ($OPENSSL, 'x509', '-in', $crt, '-noout', '-subject', '-nameopt', 'multiline,utf8,-esc_msb');
    my @cn = ($subject =~ /^\s*commonName\s+= (.*)$/mg);
    my @email = ($subject =~ /^\s*emailAddress\s+= (.*)$/mg);

    s/\\\\/\\/g foreach (@cn);
    die "$crt does not have exactly one usable Common Name; give one with -n.\n" if (!defined ($opts{'n'}) && (@cn != 1 || $cn[0] !~ $TEXT));
    die "$crt has an email address in its subject that this script does not handle; give one with -m.\n" if (!defined ($opts{'m'}) && (@email > 1 || (@email && $email[0] !~ $EMAIL)));
    return ($cn[0], $email[0] // '');
}

sub cert_sign {
    my ($ca, $file) = @_;
    my $csr = &cert_path ($ca, $file, 'csr');

    my @unused = grep { defined ($opts{$_}) } ('k', 'K', 'n', 'm');
    die "cert sign cannot use -" . join (' or -', @unused) . ": the key and subject come from the request.\n" if (@unused);
    die "There is no request $csr.\n" if (!-e $csr);
    die "$file already has a certificate. To replace it, use renew.\n" if (-e &cert_path ($ca, $file, 'crt'));
    &need_issuer ($ca);
    print &capture ($OPENSSL, 'req', '-in', $csr, '-noout', '-subject');
    my @names = &get_names (undef, &names_in ('req', $csr));
    &lock_cas;
    &issue ($ca, $file, \@names);
}

sub cert_renew {
    my ($ca, $file) = @_;
    my $crt = &need_cert ($ca, $file);

    &check_key_options;
    &need_issuer ($ca);
    my $old = &db_entry ($ca, $crt);
    &check_not_revoked ($file, $old);
    my @names = &get_names (undef, &names_in ('x509', $crt));
    &need_archive ($ca, $old);
    &lock_cas;
    &issue ($ca, $file, \@names, &renew_request ($ca, $file, $crt, \@names));
    my $new = &db_entry ($ca, $crt);
    print "Note that the subject has changed.\n    Old: $old->{'subject'}\n    New: $new->{'subject'}\n" if ($new->{'subject'} ne $old->{'subject'});
    if ($old->{'status'} eq 'valid') {
	print "The old certificate, serial number $old->{'serial'}, still works. Once the new one is installed everywhere:\n",
	    "    ca.pl -s $ca->{'name'} cert revoke-old $file $old->{'serial'}\n";
    }
}

# A new request is needed for a new key or a changed subject. Otherwise the
# old one is signed again, which needs no passphrase for the certificate's key.
sub renew_request {
    my ($ca, $file, $old_crt, $names) = @_;

    return () if (-e &cert_path ($ca, $file, 'csr') && !$opts{'K'} && !defined ($opts{'n'}) && !defined ($opts{'m'}));
    my ($cn, $email) = &subject_of ($old_crt);
    my $new_key = $opts{'K'} || !-e &cert_path ($ca, $file, 'key');
    die "There is no key or request for $file here. Renew it from a new request, or use -K to make a new key.\n" if ($new_key && !$opts{'K'});
    return (&create_request ($ca, $file, $names, $new_key, $cn, $email));
}

# The certificate about to be replaced must exist as certs/<serial>.pem too,
# since revoke-old needs it.
sub need_archive {
    my ($ca, $entry) = @_;
    my $pem = "$ca->{'dir'}/certs/$entry->{'serial'}.pem";

    die "$pem is missing, so the old certificate could not be revoked after renewal.\n" if (!-e $pem);
}

sub cert_move {
    my ($ca, $file) = @_;
    my $from = &load_ca (&get_arg ('old CA'), 'sub');
    my $old_crt = &need_cert ($from, $file);

    &check_key_options;
    die "$file is already in $ca->{'name'}.\n" if ($from->{'name'} eq $ca->{'name'});
    &check_not_revoked ($file, &db_entry ($from, $old_crt));
    foreach ('key', 'csr', 'crt') {
	my $path = &cert_path ($ca, $file, $_);
	die "$path already exists. Nothing was changed.\n" if (-e $path);
    }
    &need_issuer ($ca);
    my @names = &get_names ($file =~ /\./ ? $file : undef, &names_in ('x509', $old_crt));
    &lock_cas;
    # With a new key (-K), only the subject comes from the old certificate.
    if (!$opts{'K'}) {
	foreach (['key', 0400], ['csr', 0644]) {
	    my $old = &cert_path ($from, $file, $$_[0]);
	    next if (!-e $old);
	    &write_file (&work_dir . "/copy", 0600, &read_file ($old));
	    &install_new (&work_dir . "/copy", &cert_path ($ca, $file, $$_[0]), $$_[1]);
	}
    }
    &install_pending (&renew_request ($ca, $file, $old_crt, \@names));
    &issue ($ca, $file, \@names);
    print "The certificate from $from->{'name'} still works. Once the new one is installed everywhere:\n",
	"    ca.pl -s $from->{'name'} cert revoke $file superseded\n";
}

sub cert_revoke {
    my ($ca, $file) = @_;
    my $crt = &need_cert ($ca, $file);
    my $reason = @args ? shift (@args) : 'unspecified';

    &no_more_args;
    die "Invalid reason \"$reason\", expected " . join (', ', @REASONS) . ".\n" if (!grep { $_ eq $reason } @REASONS);
    my $entry = &db_entry ($ca, $crt);
    die "$file is already revoked.\n" if ($entry->{'status'} eq 'revoked');
    &confirm ("Revoke $file, serial number $entry->{'serial'}? This cannot be undone.");
    &lock_cas;
    &revoke_serial ($ca, $entry->{'serial'}, $reason);
    print "Now run: ca.pl -s $ca->{'name'} crl, then crl-dist.\n";
}

sub cert_revoke_old {
    my ($ca, $file) = @_;
    my $serial = @args ? &normal_serial (shift (@args)) : undef;
    my $crt = &cert_path ($ca, $file, 'crt');

    &no_more_args;
    # Given a serial number, there need not be a current certificate: that one
    # may have been issued and never installed.
    my $current = (defined ($serial) && !-e $crt) ? {'serial', '', 'subject', '', 'status', 'valid'} : &db_entry ($ca, &need_cert ($ca, $file));
    my @old = grep { $_->{'status'} eq 'valid' && $_->{'serial'} ne $current->{'serial'} &&
			 (defined ($serial) ? &normal_serial ($_->{'serial'}) eq $serial : $_->{'subject'} eq $current->{'subject'}) } &read_db ($ca);
    if (!@old) {
	die "There is no other valid certificate with serial number $serial.\n" if (defined ($serial));
	print "There are no older valid certificates for $current->{'subject'}.\n";
	return;
    }
    die "The current certificate of $file is $current->{'status'}; not revoking the others.\n" if ($current->{'status'} ne 'valid' && !defined ($serial));
    foreach (@old) {
	print "Older certificate, serial number $_->{'serial'}, good until " . &date ($_->{'expires'}) . ":\n    $_->{'subject'}\n";
    }
    &confirm ("Revoke " . (@old == 1 ? "it" : "them") . "? This cannot be undone.");
    &lock_cas;
    foreach (@old) {
	&revoke_serial ($ca, $_->{'serial'}, 'superseded');
    }
    print "Now run: ca.pl -s $ca->{'name'} crl, then crl-dist.\n";
}

sub cert_show {
    my ($ca, $file) = @_;

    &no_more_args;
    print &capture ($OPENSSL, 'x509', '-in', &find_cert ($ca, $file), '-noout', '-text');
}

# Both forms Postfix can match in relay_clientcerts or check_ccert_access.
sub cert_fingerprint {
    my ($ca, $file) = @_;
    my $crt = &find_cert ($ca, $file);
    my ($pub, $der) = (&work_dir . "/pub.pem", &work_dir . "/pub.der");

    &no_more_args;
    my ($certificate) = (&capture ($OPENSSL, 'x509', '-in', $crt, '-noout', '-fingerprint', '-sha256') =~ /=([0-9A-F:]+)/);
    &write_file ($pub, 0600, &capture ($OPENSSL, 'x509', '-in', $crt, '-noout', '-pubkey'));
    &run_quiet ($OPENSSL, 'pkey', '-pubin', '-in', $pub, '-outform', 'DER', '-out', $der);
    my ($public_key) = (&capture ($OPENSSL, 'dgst', '-sha256', '-c', $der) =~ /([0-9a-f]{2}(?::[0-9a-f]{2}){31})/);
    die "Could not read the fingerprints.\n" if (!defined ($certificate) || !defined ($public_key));
    print "SHA-256 of the certificate (changes at every renewal):\n    $certificate $file\n";
    print "SHA-256 of the public key (changes only with a new key):\n    " . uc ($public_key) . " $file\n";
}

sub cert_verify {
    my ($ca, $file) = @_;
    my $crt = &find_cert ($ca, $file);
    my $purpose = @args ? shift (@args) : ((&names_in ('x509', $crt))[0] // '') =~ /\Aemail:/ ? 'smimesign' : 'sslserver';
    my $root = &load_ca ($ca->{'parent'}, 'root');

    &no_more_args;
    die "Invalid purpose \"$purpose\".\n" if ($purpose !~ /\A[a-z]+\z/);
    # The CRLs are only as new as the last crl command, so ask the databases
    # too.
    my $entry = &db_entry ($ca, $crt);
    die "$file is $entry->{'status'}.\n" if ($entry->{'status'} ne 'valid');
    die "$ca->{'name'}, which issued $file, has been revoked.\n" if (&is_revoked ($ca));
    foreach ($root, $ca) {
	die "Cannot check revocation: $_->{'name'} has no revocation list. Run: ca.pl " . ($_->{'type'} eq 'root' ? "-r $_->{'name'} crl-root" : "-s $_->{'name'} crl") . "\n" if (!-e $_->{'crl-pem'});
    }
    my $crls = &work_dir . "/crls.pem";
    &write_file ($crls, 0600, &read_file ($root->{'crl-pem'}), &read_file ($ca->{'crl-pem'}));
    &run (&verify_command ($root->{'crt'}), '-untrusted', $ca->{'crt'}, '-purpose', $purpose, '-crl_check_all', '-CRLfile', $crls, $crt);
}

sub cert_export {
    my ($ca, $file, $format) = @_;
    my $crt = &need_cert ($ca, $file);
    my $key = &cert_path ($ca, $file, 'key');
    my $dir = "$ca->{'dir'}/export";
    my (%out, $suffix);

    if (!defined ($format)) {
	if (!@args) {
	    printf "%-10s%s\n", $_, $EXPORT_FORMATS{$_} foreach (sort (keys (%EXPORT_FORMATS)));
	}
	$format = &get_arg ('format');
    }
    &no_more_args;
    die "Invalid format \"$format\", expected " . join (', ', sort (keys (%EXPORT_FORMATS))) . ".\n" if (!$EXPORT_FORMATS{$format});
    my $has_key = ($format ne 'chain' && $format ne 'der');
    &need_ca_user;
    # Without this, a user who cannot look in there is told the key is missing.
    die "Only the owner of " . dirname ($key) . " can export from $ca->{'name'}.\n" if (!-x dirname ($key));
    die "There is no key $key.\n" if ($has_key && !-e $key);
    my $root = &load_ca ($ca->{'parent'}, 'root');

    if ($format eq 'der') {
	$out{'der'} = &work_dir . "/out.der";
	&run ($OPENSSL, 'x509', '-in', $crt, '-outform', 'DER', '-out', $out{'der'});
    }
    elsif ($format eq 'chain') {
	$out{'pem'} = &work_dir . "/out.pem";
	&write_file ($out{'pem'}, 0600, &pem ($crt), &pem ($ca->{'crt'}));
    }
    elsif ($format eq 'p12') {
	$out{'p12'} = &work_dir . "/out.p12";
	# By default, LibreSSL encrypts the certificates with RC2, which OpenSSL 3
	# does not read.
	&run ($OPENSSL, 'pkcs12', '-export', ($is_openssl3 ? () : ('-certpbe', 'PBE-SHA1-3DES')), '-in', $crt, '-inkey', $key, '-certfile', $ca->{'chain'}, '-name', $file, '-out', $out{'p12'});
    }
    else {
	my ($cert, $sub, $top) = (&pem ($crt), &pem ($ca->{'crt'}), &pem ($root->{'crt'}));
	my $clear = &clear_key ($crt, $key);
	my %content = ('key', {'key', $clear},
		       'server', {'crt', "$cert$sub", 'key', $clear},
		       'stunnel', {'pem', "$clear\n$cert\n"},
		       'courier', {'pem', "$cert$clear"},
		       'ipmi', {'cert', "$cert$sub$top", 'pem', $clear},
		       'qnap', {'crt', $cert, 'key', $clear, 'intermediate.crt', "$sub$top"});
	foreach $suffix (keys (%{$content{$format}})) {
	    $out{$suffix} = &work_dir . "/out.$suffix";
	    &write_file ($out{$suffix}, 0600, $content{$format}{$suffix});
	}
    }

    if (!-d $dir) {
	mkdir ($dir, 0700) || die "Cannot create $dir: $!\n";
    }
    foreach $suffix (sort (keys (%out))) {
	&install_replacing ($out{$suffix}, "$dir/$file-$format.$suffix", 0600);
	print "Wrote $dir/$file-$format.$suffix\n";
    }
    print "These hold an unencrypted private key. Remove them once they are installed.\n" if ($has_key && $format ne 'p12');
}

# Returns the decrypted key, after checking that it belongs to the
# certificate.
sub clear_key {
    my ($crt, $key) = @_;
    my $clear = &work_dir . "/clear.key";
    my $is_ec = (&capture ($OPENSSL, 'x509', '-in', $crt, '-noout', '-text') =~ /Public Key Algorithm: id-ecPublicKey/);

    # Appliances want the traditional "RSA PRIVATE KEY" form.
    &run ($OPENSSL, $is_ec ? 'ec' : 'rsa', '-in', $key, ($is_openssl3 && !$is_ec ? '-traditional' : ()), '-out', $clear);
    my $key_public = &capture ($OPENSSL, 'pkey', '-in', $clear, '-pubout');
    die "$key does not belong to $crt.\n" if ($key_public ne &capture ($OPENSSL, 'x509', '-in', $crt, '-noout', '-pubkey'));
    return (&read_file ($clear));
}

### Subroutines: notification.

# Covers every CA, not only the selected ones.
sub send_notifications {
    my $window = $main{'notify-days'} * $DAY;
    my $now = time ();
    my (@failed, $sent);

    die "Set notify-from and contact in the config first.\n" if (!$main{'notify-from'} || !$main{'contact'});
    foreach my $ca (&all_cas) {
	my @due;
	my $expires = &expiry ('x509', $ca->{'crt'});
	push (@due, [$main{'contact'}, "The certificate of CA $ca->{'name'}", $expires, "This is the CA itself."]) if (abs ($expires - $now) <= $window);
	if ($expires > $now && -e $ca->{'crl-pem'}) {
	    my $crl = &expiry ('crl', $ca->{'crl-pem'});
	    push (@due, [$main{'contact'}, "The revocation list of CA $ca->{'name'}", $crl, "Generate and distribute a new one."]) if ($crl - $now <= $CRL_WARN_DAYS * $DAY);
	}
	foreach my $entry (&read_db ($ca)) {
	    next if ($entry->{'status'} eq 'revoked' || $entry->{'replaced'} || abs ($entry->{'expires'} - $now) > $window);
	    my ($email) = ($entry->{'subject'} =~ m{/emailAddress=([^/]+)});
	    $email =~ s/\\//g if (defined ($email)); # OpenSSL 3 escapes some characters.
	    $email = $main{'contact'} if (!defined ($email) || $email !~ $EMAIL);
	    push (@due, [$email, "The certificate with serial number $entry->{'serial'} from $ca->{'name'}", $entry->{'expires'}, $entry->{'subject'}]);
	}
	foreach (@due) {
	    my ($email, $what, $when, $description) = @$_;
	    my $verb = $when <= $now ? 'expired' : 'expires';
	    if (eval { &send_message ($email, $what . ($when <= $now ? ' has expired' : ' is about to expire'), "$what $verb on " . &date ($when) . ".", $description); 1 }) {
		print "Told $email: $what $verb on " . &date ($when) . ".\n";
		$sent = 1;
	    }
	    else {
		print STDERR "Could not tell $email about $what: $@";
		push (@failed, $what);
	    }
	}
    }
    die "Some notifications were not sent.\n" if (@failed);
    print "Nothing is about to expire.\n" if (!$sent);
}

sub send_message {
    my ($email, $subject, @paragraphs) = @_;
    my ($fh);

    open ($fh, '|-', $main{'sendmail'}, '-t') || die "Could not run $main{'sendmail'}: $!\n";
    local $SIG{'PIPE'} = 'IGNORE';
    my $message = "From: $main{'notify-from'}\nTo: $email\nSubject: $subject\n\n" . join ("\n\n", @paragraphs) . "\n";
    my $written = syswrite ($fh, $message);
    close ($fh);
    &check_status ($main{'sendmail'});
    die "$main{'sendmail'} did not read the whole message.\n" if (!defined ($written) || $written != length ($message));
}

### Subroutines: help.

sub print_help {
    print "$VERSION\n$USAGE\n";
    &print_commands (\%COMMANDS);
    print "\nlist types: " . join (', ', @LIST_TYPES) . "\n";
    print "\nca commands:\n";
    &print_commands (\%CA_COMMANDS);
    print "\ncert commands:\n";
    &print_commands (\%CERT_COMMANDS);
    print "\nexport formats (written to the CA's export directory):\n";
    &print_commands (\%EXPORT_FORMATS);
    print <<END;

A name is a host name, an IP address or an email address. One email address
makes an email certificate; anything else makes a host certificate.

-c  config file (default $DEFAULT_CONFIG); the CAs are in its directory
-r  root CA            -s  subordinate CA       (directory names)
-n  Common Name        -m  contact email in the subject
-k  key type, e.g. rsa:3072 or ec:secp384r1
-d  days               -K  new key, for renew and move
-y  do not ask for confirmation
END
}

sub print_commands {
    my ($commands) = @_;

    foreach my $command (sort (keys (%$commands))) {
	printf "%-34s%s\n", $command, $$commands{$command};
    }
}
