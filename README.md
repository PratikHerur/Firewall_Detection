# Campus Firewall Probe

A command-line tool that tells you **what your current network connection can and can't reach**, and at which layer a connection fails.

## Why this exists

"The network" is rarely one thing. On the same campus or office network, a site can load in one room and fail in another, work over Ethernet but not Wi-Fi, or work on port 443 and fail on port 22\. From the user's side it just looks like "the site is down", and a browser alone can't tell you why.

Common reasons the same network behaves differently from place to place:

- **Different subnets or VLANs.** Wired, Wi-Fi, guest, lab and hostel networks are often separate segments with their own firewall rules.  
- **Different policies per connection type.** Ethernet ports and Wi-Fi SSIDs can be mapped to different rules, and the same user may be treated differently on each.  
- **Port-based rules.** Many networks allow web ports (80, 443\) and restrict others such as SSH (22), FTP (21), mail or game ports.  
- **Different DNS per segment.** Each subnet may be handed a different resolver, and some resolvers filter or rewrite answers.  
- **Address-based filtering.** A site is served from many IP addresses, and a rule may drop some of them while others work. Browsers retry the next address, but some downloaders and installers don't.  
- **Inspection of the connection itself.** Some devices look at the hostname in the TLS handshake (SNI) and reset the connection, or inject resets, so the failure appears only after the connection starts.  
- **Sign-in state.** Captive portals and device authentication can allow traffic only after login.

## What the tool does

Run one command and it runs **every test in one pass**, then reports for each target whether the connection **succeeded or failed, and at which layer it failed**. You don't need to know in advance whether the problem is DNS, a blocked port or a reset TLS handshake: the full picture comes out of a single run.

The layers it checks:

- **DNS** (`dns_test2.py`): whether the name resolves using the network's default resolver. If this fails, the name is blocked or rewritten, or the resolver timed out, and nothing after it means much.  
- **ICMP** (`icmp_test.py`): whether ping and TTL-limited probes get through. Many networks drop ICMP deliberately, so silence alone isn't proof of a block.  
- **Ports** (`port_test.py`): whether TCP connections to common ports succeed and the service actually answers. A failure means that port is dropped or refused on your connection.  
- **HTTPS** (`https_test.py`): whether TCP connects, the TLS handshake finishes and an HTTP response comes back. It shows exactly where the connection stops (see below).

### Port result statuses

- `OPEN_VERIFIED`: the port accepted a connection and the service replied as expected.  
- `OPEN_SILENT`: the port accepted a connection but nothing identifiable replied. Inconclusive.  
- `CLOSED`: the connection was actively refused. The host is reachable but nothing listens there.  
- `FILTERED`: no reply or a timeout. Something is silently dropping the traffic.

### Where an HTTPS connection stops

- **No reply to the SYN:** the address or port is being dropped.  
- **TCP connects, then a reset right after the TLS Client Hello:** filtering on the hostname (SNI) or the handshake.  
- **Handshake completes, reset mid-transfer:** size or content limits, or an unstable path.  
- **Full response:** reachable.

## Requirements

- Python 3.9 or newer.  
- Raw ICMP or TTL-limited probes may need administrator or root rights. If a test reports a permission error, rerun from an elevated terminal.

## Usage

```sh
cd src
python placeholder_main.py
```

That's the whole workflow. It runs all tests against the default targets and writes the results to `src/results.csv`. Each run overwrites the previous file, so give it a name if you want to keep it:

```sh
python placeholder_main.py --output results_lab_ethernet.csv
```

Name the file after where you ran it (room, connection type, date), so runs from different spots don't get mixed up.

### Check a specific website

If you only care about one site, give it as the target. All tests still run, just against that site:

```sh
python placeholder_main.py --target example.com
```

Run `python placeholder_main.py --help` for the full list of options.

### Options

- `--output <file>`: CSV file to write results to. Default: `results.csv`. *(Available)*  
- `--target <host>`: run the full set of tests against one hostname or IP instead of the default list. *(Planned)*  
- `--ports <list>`: ports to check, for example `22,80,443`. *(Planned)*

"Planned" options are the intended interface. Keep this list in sync with `--help` and remove the labels once everything exists.

## Reading the results

- **Read top to bottom.** A DNS failure explains everything after it. If DNS is fine, look at the port, then the TLS result.  
- **Test with the network's default resolver.** A custom one such as 8.8.8.8 can time out on networks that only allow their own.  
- **One failing address isn't a blocked site.** Check whether other addresses for the same hostname work before drawing a conclusion.  
- **`FILTERED` doesn't say who dropped the packets.** It could be your network, an upstream provider, or the destination's own firewall.  
- **A reset may be injected.** If the TTL of a reset clearly differs from the TTL of the server's earlier packets, a device in the middle probably sent it. Treat this as a strong hint, not proof.  
- **Repeat surprising results** at a different time before concluding anything.

## Port tests need a working target

A port result only means something if a service is listening at the target and the target's own firewall allows the port. Otherwise `CLOSED` or `FILTERED` may come from the target, not your network. If you run your own test server:

- Give it a public IP. Private addresses such as `192.168.x.x` and `10.x.x.x` aren't reachable from outside their own network.  
- Open the ports in the provider's firewall (for example an AWS security group) and in the server's OS firewall, and run a listener on each port you test.  
- Use key-based SSH only, expose only the ports you test, and keep nothing private on the machine.  
- If the IP changes after a restart, update the target address.

## Limitations

- A report describes one connection at one moment. It shows where a connection fails, not who is responsible.  
- Throttling and deeper content-based filtering can be invisible to these tests.  
- Only test networks and servers you're authorised to use.

