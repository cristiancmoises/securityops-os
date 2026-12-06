# The securityops Guix channel

The Security Ops applications come from the authenticated `securityops`
channel together with nonguix and small-guix; small-guix's gocix and sops-guix
dependencies are pinned explicitly. XMonad's XLibre server ships inside the
`securityops` channel itself. Every entry in the channel closure carries its
published channel introduction, and the exact closure is pinned in
[`channels.guix`](../channels.guix).

## Use the channel on any Guix system

```scheme
;; ~/.config/guix/channels.scm
(cons (channel
        (name 'securityops)
        (url "https://git.securityops.com.br/cristiancmoises/securityops-channel.git")
        (branch "main")
        (introduction
         (make-channel-introduction
          "1662809a25bf267088b0c066eed8992bd52da8d7"
          (openpgp-fingerprint
           "0CFA 43B9 AA96 42EA AF2B  E983 C4C6 61C9 ECFB 46E8"))))
      %default-channels)
```

```sh
guix pull
guix install evelin-bin zupt turborec torando-gui
```

The channel depends on nonguix. Use this repository's `channels.guix` for the
complete pinned set without assembling dependencies by hand.

Browse the channel at
<https://git.securityops.com.br/cristiancmoises/securityops-channel>.

> [!NOTE]
> Guix may warn that a channel is "not trusted" when its introduction is not
> also listed in the invoking user's `trusted-channels.scm`. The pinned entries
> still carry their published introductions and commit authentication stays
> enabled; the warning records local consent state. Do not work around it with
> `--disable-authentication`.

## Binary substitutes

The live image, installed systems, the guided installer and `build.sh` use these
substitute servers, in order:

1. `https://substitutes.securityops.com.br`
2. `https://ci.guix.gnu.org`

No other default substitute server is kept, and cache misses build from source.
The two Ed25519 public keys are versioned in this repository. Authorize them
once on a machine that does not already trust them:

```sh
sudo guix archive --authorize < substitutes.securityops.com.br.pub
sudo guix archive --authorize < ci.guix.gnu.org.pub
```

This restriction applies to binary substitutes only; a source build can still
fetch the pinned channel repositories and upstream source archives.
