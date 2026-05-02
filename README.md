# Signal proxy with socks5h upstream support

I wanted to run a proxy for <https://signal.org> for censorship
circumvention. Existing recommended setup includes two nginx'es, one
looking into other, running in a container. The first nginx terminates
outer TLS, the next nginx prereads SNI from the inner TLS and forwards
it to the appropriate host (all possible hosts are listed in the
second nginx config, twice).

On a low-resource VPS where I didn't want to run containers, I've set
up a second nginx instance on the system itself. It all worked for a
while, but there were some annoyances.

Sometimes Signal upgrades, and the list of hosts to forward according
to SNI changes, with hosts added or removed. The principle remains the
same, but as far as I know there is no way to say to nginx "just take
the SNI and use it as the destination hostname".

Eventually I wanted socks5 upstream with name resolution on the server
end, and that's where nginx became completely unsatisfactory (I guess
I could socksify the inner nginx with LD_PRELOAD, but name resoluton
would remain local). So I decided to vibecode a single,
system-independent binary that would replace my two nginx'es, with no
need to list concrete services under `*.signal.org`. All configurable
options are available as CLI flags. My inspiration was
[mtg](https://github.com/9seconds/mtg), which I find very convenient
to run.

Features:
  * Socks5 support (-socks5 ip.addr.e.ss:port), remote name resolution
  * Decoy answer (redirect) to plain http within the upper TLS, with
    `-location` option
  * No need to restart or reload on certificate/key file update, after
    10sec maximum the new files are used
	
