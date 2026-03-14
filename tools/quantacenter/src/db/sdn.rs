// ===========================================================================
// QuantaCenter SDN Database Operations
// File: tools/quantacenter/src/db/sdn.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use crate::sdn::network_manager::{FirewallRule, SdnNetwork, SdnPort, SdnTunnel, SecurityGroup};
use crate::sdn::SdnStatus;
use anyhow::Result;

impl Database {
    // --- Network operations ---

    pub fn insert_sdn_network(
        &self, name: &str, vni: i64, subnet: &str,
        gateway: Option<&str>, dhcp_start: Option<&str>, dhcp_end: Option<&str>,
    ) -> Result<SdnNetwork> {
        let id = uuid::Uuid::new_v4().to_string();
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO sdn_networks (id, name, vni, subnet, gateway, dhcp_start, dhcp_end) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![id, name, vni, subnet, gateway, dhcp_start, dhcp_end],
            )?;
        }
        self.get_sdn_network(&id)
    }

    pub fn get_sdn_network(&self, id: &str) -> Result<SdnNetwork> {
        let conn = self.conn();
        let net = conn.query_row(
            "SELECT id, name, vni, subnet, gateway, dhcp_start, dhcp_end, mtu, pqc_encrypted, state, created_at \
             FROM sdn_networks WHERE id = ?1",
            [id],
            |row| Ok(SdnNetwork {
                id: row.get(0)?,
                name: row.get(1)?,
                vni: row.get(2)?,
                subnet: row.get(3)?,
                gateway: row.get(4)?,
                dhcp_start: row.get(5)?,
                dhcp_end: row.get(6)?,
                mtu: row.get(7)?,
                pqc_encrypted: row.get::<_, i64>(8)? != 0,
                state: row.get(9)?,
                created_at: row.get(10)?,
            }),
        )?;
        Ok(net)
    }

    pub fn list_sdn_networks(&self) -> Result<Vec<SdnNetwork>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, vni, subnet, gateway, dhcp_start, dhcp_end, mtu, pqc_encrypted, state, created_at \
             FROM sdn_networks ORDER BY name",
        )?;
        let nets = stmt.query_map([], |row| Ok(SdnNetwork {
            id: row.get(0)?,
            name: row.get(1)?,
            vni: row.get(2)?,
            subnet: row.get(3)?,
            gateway: row.get(4)?,
            dhcp_start: row.get(5)?,
            dhcp_end: row.get(6)?,
            mtu: row.get(7)?,
            pqc_encrypted: row.get::<_, i64>(8)? != 0,
            state: row.get(9)?,
            created_at: row.get(10)?,
        }))?.collect::<Result<Vec<_>, _>>()?;
        Ok(nets)
    }

    pub fn delete_sdn_network(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM sdn_networks WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    // --- Security Group operations ---

    pub fn insert_security_group(&self, name: &str, network_id: &str, description: &str) -> Result<SecurityGroup> {
        let id = uuid::Uuid::new_v4().to_string();
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO sdn_security_groups (id, name, network_id, description) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![id, name, network_id, description],
            )?;
        }
        self.get_security_group(&id)
    }

    pub fn get_security_group(&self, id: &str) -> Result<SecurityGroup> {
        let conn = self.conn();
        let sg = conn.query_row(
            "SELECT id, name, network_id, description FROM sdn_security_groups WHERE id = ?1",
            [id],
            |row| Ok(SecurityGroup {
                id: row.get(0)?,
                name: row.get(1)?,
                network_id: row.get(2)?,
                description: row.get(3)?,
            }),
        )?;
        Ok(sg)
    }

    pub fn list_security_groups(&self) -> Result<Vec<SecurityGroup>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, network_id, description FROM sdn_security_groups ORDER BY name",
        )?;
        let groups = stmt.query_map([], |row| Ok(SecurityGroup {
            id: row.get(0)?,
            name: row.get(1)?,
            network_id: row.get(2)?,
            description: row.get(3)?,
        }))?.collect::<Result<Vec<_>, _>>()?;
        Ok(groups)
    }

    pub fn delete_security_group(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM sdn_security_groups WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    // --- Firewall Rule operations ---

    pub fn insert_firewall_rule(
        &self, sg_id: &str, direction: &str, protocol: Option<&str>,
        port_min: Option<i64>, port_max: Option<i64>, action: &str, priority: i64,
    ) -> Result<FirewallRule> {
        let id = uuid::Uuid::new_v4().to_string();
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO sdn_rules (id, sg_id, direction, protocol, port_min, port_max, action, priority) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![id, sg_id, direction, protocol, port_min, port_max, action, priority],
            )?;
        }
        self.get_firewall_rule(&id)
    }

    pub fn get_firewall_rule(&self, id: &str) -> Result<FirewallRule> {
        let conn = self.conn();
        let rule = conn.query_row(
            "SELECT id, sg_id, direction, protocol, port_min, port_max, remote_sg_id, remote_cidr, action, priority \
             FROM sdn_rules WHERE id = ?1",
            [id],
            |row| Ok(FirewallRule {
                id: row.get(0)?,
                sg_id: row.get(1)?,
                direction: row.get(2)?,
                protocol: row.get(3)?,
                port_min: row.get(4)?,
                port_max: row.get(5)?,
                remote_sg_id: row.get(6)?,
                remote_cidr: row.get(7)?,
                action: row.get(8)?,
                priority: row.get(9)?,
            }),
        )?;
        Ok(rule)
    }

    pub fn list_firewall_rules_for_sg(&self, sg_id: &str) -> Result<Vec<FirewallRule>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, sg_id, direction, protocol, port_min, port_max, remote_sg_id, remote_cidr, action, priority \
             FROM sdn_rules WHERE sg_id = ?1 ORDER BY priority DESC",
        )?;
        let rules = stmt.query_map([sg_id], |row| Ok(FirewallRule {
            id: row.get(0)?,
            sg_id: row.get(1)?,
            direction: row.get(2)?,
            protocol: row.get(3)?,
            port_min: row.get(4)?,
            port_max: row.get(5)?,
            remote_sg_id: row.get(6)?,
            remote_cidr: row.get(7)?,
            action: row.get(8)?,
            priority: row.get(9)?,
        }))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rules)
    }

    pub fn delete_firewall_rule(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM sdn_rules WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    // --- Port operations ---

    pub fn insert_sdn_port(
        &self, network_id: &str, vm_id: &str, mac: &str, ip: Option<&str>, host_id: &str,
    ) -> Result<SdnPort> {
        let id = uuid::Uuid::new_v4().to_string();
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO sdn_ports (id, network_id, vm_id, mac, ip, host_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![id, network_id, vm_id, mac, ip, host_id],
            )?;
        }
        self.get_sdn_port(&id)
    }

    pub fn get_sdn_port(&self, id: &str) -> Result<SdnPort> {
        let conn = self.conn();
        let port = conn.query_row(
            "SELECT id, network_id, vm_id, mac, ip, sg_ids, host_id, state FROM sdn_ports WHERE id = ?1",
            [id],
            |row| Ok(SdnPort {
                id: row.get(0)?,
                network_id: row.get(1)?,
                vm_id: row.get(2)?,
                mac: row.get(3)?,
                ip: row.get(4)?,
                sg_ids: row.get(5)?,
                host_id: row.get(6)?,
                state: row.get(7)?,
            }),
        )?;
        Ok(port)
    }

    pub fn list_sdn_ports(&self) -> Result<Vec<SdnPort>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, network_id, vm_id, mac, ip, sg_ids, host_id, state FROM sdn_ports ORDER BY vm_id",
        )?;
        let ports = stmt.query_map([], |row| Ok(SdnPort {
            id: row.get(0)?,
            network_id: row.get(1)?,
            vm_id: row.get(2)?,
            mac: row.get(3)?,
            ip: row.get(4)?,
            sg_ids: row.get(5)?,
            host_id: row.get(6)?,
            state: row.get(7)?,
        }))?.collect::<Result<Vec<_>, _>>()?;
        Ok(ports)
    }

    pub fn list_sdn_ports_for_network(&self, network_id: &str) -> Result<Vec<SdnPort>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, network_id, vm_id, mac, ip, sg_ids, host_id, state FROM sdn_ports WHERE network_id = ?1",
        )?;
        let ports = stmt.query_map([network_id], |row| Ok(SdnPort {
            id: row.get(0)?,
            network_id: row.get(1)?,
            vm_id: row.get(2)?,
            mac: row.get(3)?,
            ip: row.get(4)?,
            sg_ids: row.get(5)?,
            host_id: row.get(6)?,
            state: row.get(7)?,
        }))?.collect::<Result<Vec<_>, _>>()?;
        Ok(ports)
    }

    pub fn delete_sdn_port(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM sdn_ports WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    // --- SDN Status ---

    pub fn get_sdn_status(&self) -> Result<SdnStatus> {
        let conn = self.conn();
        let nets: i64 = conn.query_row("SELECT COUNT(*) FROM sdn_networks", [], |row| row.get(0))?;
        let active: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sdn_networks WHERE state = 'active'",
            [],
            |row| row.get(0),
        )?;
        let ports: i64 = conn.query_row("SELECT COUNT(*) FROM sdn_ports", [], |row| row.get(0))?;
        let sgs: i64 = conn.query_row("SELECT COUNT(*) FROM sdn_security_groups", [], |row| row.get(0))?;
        let tunnels: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sdn_tunnels WHERE state = 'up'",
            [],
            |row| row.get(0),
        )?;
        Ok(SdnStatus {
            networks_total: nets,
            networks_active: active,
            ports_total: ports,
            security_groups_total: sgs,
            tunnels_up: tunnels,
        })
    }

    /// Get used IPs for a network (for IPAM allocation).
    pub fn get_used_ips_for_network(&self, network_id: &str) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT ip FROM sdn_ports WHERE network_id = ?1 AND ip IS NOT NULL",
        )?;
        let ips = stmt.query_map([network_id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ips)
    }
}
