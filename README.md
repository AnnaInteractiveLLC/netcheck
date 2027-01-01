# netcheck

When your internet goes out, `netcheck` tells you which link is broken:

- your Mac to the router
- the router to the modem
- the modem to your ISP

It then suggests what to try first. It runs offline, needs no `sudo`, and has no third-party dependencies. macOS only.

## Example

Illustrative output during an ISP outage:

```
  Mac       OK        Wi-Fi (en0), address 192.168.1.20
  Router    OK        192.168.1.1  2 ms, 0% loss
  Modem     OK        192.168.100.1  5 ms, 0% loss
  ISP       FAILED    10.20.30.40  no answer
  Internet  FAILED    1.1.1.1  no answer
  Internet  FAILED    8.8.8.8  no answer
  DNS       FAILED    name lookups fail

The problem is between your modem and your ISP: your router and modem both answer.
  1. Check the modem's online light and the cable coming in from the wall.
  2. Restart the modem once. If that doesn't help, check for an outage or call your ISP.
```

## Install

You need [Rust](https://rustup.rs). Install while your internet still works:

```
cargo install --git https://github.com/AnnaInteractiveLLC/netcheck
```

## Use

```
netcheck
```

Run it once while everything works. It finds and remembers your modem and ISP addresses, which makes the answer more precise during an outage.

It looks for your modem at the address it last used, then at common modem addresses, then right behind the router. Many modems have no address your Mac can reach. In that case `netcheck` asks the router, over UPnP, whether its modem port is connected.

If your modem has an address that `netcheck` doesn't find:

```
netcheck --modem 192.168.0.1
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Everything works |
| 1 | Mac to router |
| 2 | Router to modem, or somewhere past the router if nothing can be learned about the modem |
| 3 | Modem to ISP (certain or likely), or inside the ISP's network |
| 4 | Only name lookups (DNS) fail |
| 5 | Connected, but losing packets |
| 64 | Bad arguments |

## Limits

- It assumes the router and modem are separate boxes.
- Some routers stop reaching the modem when the ISP drops. That looks like a router-to-modem fault, so check the modem's online light too.
- Some routers don't support UPnP or have it turned off, and some say the modem is connected even when it isn't.
- It checks IPv4 only.

## Privacy

`netcheck` sends pings and connection attempts to `1.1.1.1` and `8.8.8.8`, pings common modem addresses, asks your router for its status, and looks up `example.com` (and `apple.com` if that fails). It reports nothing to anyone. Remembered addresses stay on your Mac, in `~/Library/Application Support/netcheck/`.

## License

[MIT](LICENSE)
