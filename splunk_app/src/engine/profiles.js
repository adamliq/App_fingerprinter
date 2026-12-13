// Per-host history for the Novelty pillar, mirroring fortiprint/baseline.py.
// JSON format is identical to the Python tool's profiles.json, so baselines
// can move between the CLI and the browser.
import { subnetOf } from "./net.js";
import { isOk } from "./aggregate.js";

const newHost = () => ({ sessions: 0, peers: new Set(), peer_services: new Set(), services: new Set(),
                         subnets: new Set(), first_seen: 0, last_seen: 0 });

export class ProfileStore {
  constructor() {
    this.hosts = new Map();
    this.peerSources = new Map(); // dst -> Set(src)
  }

  update(agg) {
    let h = this.hosts.get(agg.entity);
    if (!h) { h = newHost(); this.hosts.set(agg.entity, h); }
    h.sessions += 1;
    h.first_seen = h.first_seen || agg.start;
    h.last_seen = Math.max(h.last_seen, agg.end);
    for (const e of agg.edges) {
      if (!isOk(e)) continue; // blocked attempts never become "normal"
      h.peers.add(e.dst);
      h.peer_services.add(`${e.dst}|${e.service}`);
      h.services.add(e.service);
      h.subnets.add(subnetOf(e.dst));
      let s = this.peerSources.get(e.dst);
      if (!s) { s = new Set(); this.peerSources.set(e.dst, s); }
      s.add(agg.entity);
    }
  }

  get(entity) { return this.hosts.get(entity) || null; }

  peerPopularity(dst, exclude) {
    const s = this.peerSources.get(dst);
    if (!s) return 0;
    return s.size - (s.has(exclude) ? 1 : 0);
  }

  toJSON() {
    const sorted = (set) => [...set].sort();
    const hosts = {};
    for (const [k, v] of this.hosts) {
      hosts[k] = { sessions: v.sessions, peers: sorted(v.peers), peer_services: sorted(v.peer_services),
                   services: sorted(v.services), subnets: sorted(v.subnets),
                   first_seen: v.first_seen, last_seen: v.last_seen };
    }
    const peer_sources = {};
    for (const [k, v] of this.peerSources) peer_sources[k] = sorted(v);
    return { hosts, peer_sources };
  }

  static fromJSON(data) {
    const ps = new ProfileStore();
    for (const [k, v] of Object.entries(data.hosts || {})) {
      ps.hosts.set(k, { sessions: v.sessions, peers: new Set(v.peers), peer_services: new Set(v.peer_services),
                        services: new Set(v.services), subnets: new Set(v.subnets),
                        first_seen: v.first_seen, last_seen: v.last_seen });
    }
    for (const [k, v] of Object.entries(data.peer_sources || {})) ps.peerSources.set(k, new Set(v));
    return ps;
  }
}
