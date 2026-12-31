# ca.pl

A command-line tool for running a small private certificate authority with a root CA, subordinate CAs, and certificates for hosts and email. It is a Perl wrapper around `openssl`, written for OpenBSD and LibreSSL.

- One readable config file. The OpenSSL configs are generated for each operation, so there are none to maintain.
- Several root and subordinate CAs side by side, for moving from one generation to the next.
- Subject alternative names on the command line, and kept automatically at renewal.
- Never overwrites a key, a certificate or a CA.
- Exports the file bundles that Postfix, Dovecot, stunnel, Courier, IPMI, QNAP and PKCS#12 importers want.

## Requirements

- Perl 5.14 or later. Only core modules are used, plus `OpenBSD::Pledge` and `OpenBSD::Unveil`, which come with OpenBSD.
- `openssl`: LibreSSL or OpenSSL 3.
- `scp` for publishing and `sendmail` for notices.

It has been tested on OpenBSD and Linux with LibreSSL 4.4.0 and OpenSSL 3.0.13. Pledge and unveil are used on OpenBSD only.

## Setup

```sh
mkdir -p /var/db/CA
cp ca.conf.sample /var/db/CA/ca.conf      # then edit it
chown root /var/db/CA/ca.conf; chmod 644 /var/db/CA/ca.conf
ca.pl ca create-rootca "Example 2027 Root CA"
ca.pl ca create-subca "Example 2027 Subordinate CA"
```

This makes `/var/db/CA/2027rootCA` and `/var/db/CA/2027subCA`, named by `default-rootca` and `default-subca`, or by `-r` and `-s`. Install the root certificate, `2027rootCA/certs/2027rootCA.crt`, on your devices.

## Everyday use

```sh
ca.pl cert create nas nas.example.org 192.0.2.7     # host certificate
ca.pl -n "Pat Smith" cert create pat pat@example.org   # email certificate
ca.pl cert export nas server                        # files to install
ca.pl cert renew nas                                # same names
ca.pl cert renew nas +files.example.org -192.0.2.7  # change the names
ca.pl cert revoke-old nas                           # once the new one is installed
ca.pl crl all && ca.pl crl-dist all                 # new revocation lists
ca.pl cert list expiring
ca.pl notify                                        # from cron
```

`ca.pl -h` lists every command. With no command, `ca.pl` prompts for them. There, `ca use 2023rootCA 2023subca` switches to other CAs, and the prompt shows which are selected. On the command line, use `-r` and `-s`.

**Names.** One email address makes an email certificate, for S/MIME and for logging in as a TLS client. Host names and IP addresses make a host certificate, for TLS servers and clients.

**Renewal** signs the new certificate first. The old one keeps working until you revoke it. The key stays the same unless you give `-K`.

**Verifying** (`ca.pl cert verify nas`) checks the chain, the purpose, the dates and revocation at both levels, and exits non-zero if anything is wrong, including a missing or expired revocation list.

**Older certificates** can still be examined by serial number, as `cert list` shows it: `cert show 7C`, `cert verify 7C`, `cert fingerprint 7C`.

A revoked certificate can be renewed only with a new key (`-K`), since it may have been revoked because its key was stolen.

**Signing a request from elsewhere.** Put it in the subordinate CA's `certs` directory as `web.csr`, then `ca.pl cert sign web`. Its key must be RSA of at least 2048 bits, or ECDSA with `prime256v1`, `secp384r1` or `secp521r1`.

**Exports** go to the subordinate CA's `export` directory. Most contain an unencrypted key, so remove them once they are installed. `chain` and `der` do not. An export is not updated by a renewal; run it again.

**Trusting two CAs at once.** While moving from one root to another, anything that takes a file of trusted CAs can be given both: `cat 2023subca-chain.pem 2027subCA-chain.pem > both.pem`.

**Revocation lists** are written in both forms: `<CA>.crl` (DER, for `crl-url`) and `<CA>-crl.pem`. They last `crl-days`. `notify` warns when one has a week left.

## Key types

RSA (`rsa:2048`, `rsa:3072`, `rsa:4096`) and ECDSA (`ec:prime256v1`, `ec:secp384r1`) work for root CAs, subordinate CAs and certificates, in any combination. Set `rootca-key`, `subca-key` and `cert-key` in `ca.conf`, or use `-k` for one command:

```sh
ca.pl -k ec:prime256v1 cert create web web.example.org
ca.pl -K -k ec:prime256v1 cert renew nas     # change an existing certificate's key type
```

The defaults are RSA, 4096 bits for CAs and 2048 for certificates, because some appliances accept nothing else. A certificate can have an RSA key when its CA uses ECDSA, but whatever checks it must then support ECDSA.

Post-quantum and hybrid certificates are not supported yet. They depend on support in `openssl`. Hybrid key exchange in TLS 1.3 does not involve certificates and works with the ones made here.

## Moving to a new CA

Create the new root and subordinate CA, and install the new root on your devices. Then, as each certificate comes up for renewal:

```sh
ca.pl cert move nas 2023subca      # issue it from the new CA, with the same key and names
ca.pl -s 2023subca cert revoke nas superseded
```

## Taking on an older CA

`ca.pl ca adopt <directory>` takes on a CA made by ca.pl 1.9 or earlier; adopt the root first. It expects `certs/<directory>.crt`, `private/<directory>.key` and `ca.db.index` in the directory, adds a `ca.conf` and a chain file, and changes nothing else.

## Running without root

Nothing in `ca.pl` needs root. A dedicated user keeps `openssl` from running as root, and keeps the keys away from your own account. As root:

```sh
useradd -g =uid -d /var/empty -s /sbin/nologin -c "Certificate authority" _ca   # OpenBSD
chown root:_ca /var/db/CA && chmod 1775 /var/db/CA
chown -R _ca:_ca /var/db/CA/2027rootCA /var/db/CA/2027subCA    # each CA you use
rm -f /var/db/CA/.lock
echo "user: _ca" >> /var/db/CA/ca.conf
```

and in `/etc/doas.conf`:

```
permit persist yourname as _ca cmd /usr/local/sbin/ca.pl
```

Then use `doas -u _ca /usr/local/sbin/ca.pl`. Run as root, `ca.pl` becomes `_ca` itself.

- `/var/db/CA/ca.conf` stays owned by root, since it names the programs to run. The sticky bit (the `1` in `1775`) is what lets `_ca` create CAs beside it without being able to replace it. `ca.pl` refuses a config that someone else could replace.
- Each CA's directory, including its own `ca.conf`, belongs to `_ca`.
- Any user can run `list`, `ca show`, `crl-dist` and `ca publish`, so publishing can use your own ssh key.
- `ca.pl` itself must be owned by root and not writable by anyone else.

## Security notes

- `openssl` prompts for passphrases itself; they never pass through the script.
- Keys in `private` are encrypted with AES-256.
- A CA's key can be kept offline. Put it back in the CA's `private` directory when you need it; the script says so if it is missing.
- Subordinate CAs cannot create further CAs (`pathlen:0`).
- Requests are not trusted: names and extensions come from the command line and the config, and only the subject and key come from the request. `cert sign` shows the subject and names before signing.
- `crl-dist` and `ca publish` send copies of plain files that belong to the CA's owner, and refuse links. So when you publish as yourself, whoever controls the CA's user cannot make you send one of your own files.
- Pledge and unveil confine the script, not the programs it runs, since `exec` clears both.
