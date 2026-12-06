//! The bridge FDB of a plain (no `vni`) broadcast domain (#1738): the dump
//! row the driver reads, and its mapping to the `FdbTable` a `GetFdb` reply
//! carries. `RawFdbEntry` keeps the port, the dynamic flag and the VLAN
//! so other consumers (MAC limit, #1779) count from the same dump.

use nos_proto::{FdbTable, MacEntry, MacKind, MacSource, DUMP_MAX_ROWS};

/// One bridge FDB entry as the kernel reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFdbEntry {
    /// `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
    /// Kernel name of the bridge port (the bridge itself for its own MACs).
    pub port: String,
    /// VLAN id, 0 when the entry has none.
    pub vlan: u16,
    /// `NUD_PERMANENT`.
    pub permanent: bool,
    /// `NTF_EXT_LEARNED`: installed by `nos-fdbd` or another daemon.
    pub extern_learn: bool,
    /// `NUD_NOARP`: a static entry.
    pub noarp: bool,
    /// Seconds since a frame from the MAC was seen.
    pub age_secs: Option<u32>,
}

impl RawFdbEntry {
    /// Learned by the bridge and ages out: what `clear fdb` may delete and
    /// what a MAC limit counts.
    pub fn dynamic(&self) -> bool {
        !self.permanent && !self.noarp && !self.extern_learn
    }

    fn kind(&self) -> MacKind {
        if self.dynamic() {
            MacKind::Dynamic
        } else if self.permanent {
            MacKind::Permanent
        } else {
            MacKind::Static
        }
    }
}

/// Entries on a VXLAN port belong to `nos-fdbd`; none is shown or cleared here.
pub fn is_vxlan_port(port: &str) -> bool {
    port.starts_with("vx")
}

/// The entries `GetFdb`/`ClearFdb` act on: not on a VXLAN port, matching the
/// optional MAC and port.
pub fn matching<'a>(
    entries: &'a [RawFdbEntry],
    mac: Option<&'a str>,
    port: Option<&'a str>,
) -> impl Iterator<Item = &'a RawFdbEntry> {
    entries.iter().filter(move |e| {
        !is_vxlan_port(&e.port)
            && mac.is_none_or(|m| e.mac == m)
            && port.is_none_or(|p| e.port == p)
    })
}

/// The reply table: the same `FdbTable` as `nos-fdbd`'s, `vni: 0`.
pub fn table(
    domain: &str,
    bridge: Option<&str>,
    entries: &[RawFdbEntry],
    mac: Option<&str>,
) -> FdbTable {
    let mut macs: Vec<MacEntry> = matching(entries, mac, None)
        .map(|e| MacEntry {
            mac: e.mac.clone(),
            source: MacSource::Local,
            vtep: None,
            vteps: Vec::new(),
            esi: None,
            interface: Some(e.port.clone()),
            age_secs: e.age_secs,
            vlan: Some(e.vlan).filter(|v| *v != 0),
            kind: Some(e.kind()),
        })
        .collect();
    macs.sort_by(|a, b| (&a.mac, a.vlan).cmp(&(&b.mac, b.vlan)));
    let truncated = macs.len() > DUMP_MAX_ROWS;
    macs.truncate(DUMP_MAX_ROWS);
    FdbTable {
        domain: domain.to_string(),
        vni: 0,
        bridge: bridge.map(str::to_string),
        vxlan: None,
        macs,
        neighbours: Vec::new(),
        flood: Vec::new(),
        segments: Vec::new(),
        neigh_suppress: false,
        inner_vlans: Vec::new(),
        mcast_sync: Vec::new(),
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(mac: &str, port: &str) -> RawFdbEntry {
        RawFdbEntry {
            mac: mac.into(),
            port: port.into(),
            vlan: 0,
            permanent: false,
            extern_learn: false,
            noarp: false,
            age_secs: Some(3),
        }
    }

    #[test]
    fn kinds_and_dynamic() {
        let mut p = e("02:00:00:00:00:01", "br1");
        p.permanent = true;
        let mut s = e("02:00:00:00:00:02", "eth1");
        s.noarp = true;
        let mut x = e("02:00:00:00:00:03", "eth1");
        x.extern_learn = true;
        assert!(e("02:00:00:00:00:04", "eth1").dynamic());
        assert!(!p.dynamic() && !s.dynamic() && !x.dynamic());
        let t = table(
            "d",
            Some("br1"),
            &[p, s, x, e("02:00:00:00:00:04", "eth1")],
            None,
        );
        let kinds: Vec<_> = t.macs.iter().map(|m| m.kind.unwrap()).collect();
        assert_eq!(
            kinds,
            [
                MacKind::Permanent,
                MacKind::Static,
                MacKind::Static,
                MacKind::Dynamic
            ]
        );
        assert_eq!(t.vni, 0);
    }

    #[test]
    fn vxlan_ports_are_skipped_and_filters_apply() {
        let all = vec![
            e("02:00:00:00:00:01", "eth1"),
            e("02:00:00:00:00:01", "vx100"),
            e("02:00:00:00:00:02", "eth2"),
        ];
        assert_eq!(table("d", None, &all, None).macs.len(), 2);
        assert_eq!(
            table("d", None, &all, Some("02:00:00:00:00:02")).macs.len(),
            1
        );
        assert_eq!(matching(&all, None, Some("eth2")).count(), 1);
        assert_eq!(matching(&all, None, Some("vx100")).count(), 0);
    }
}
