// ===========================================================================
// QuantaCenter SDN Database Operations
// File: tools/quantacenter/src/db/sdn.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use crate::sdn::network_manager::{FirewallRule, SdnNetwork, SdnPort, SecurityGroup};
use crate::sdn::SdnStatus;
use anyhow::Result;

fn map_sdn_network(row: &tokio_postgres::Row) -> SdnNetwork {
    SdnNetwork {
        id: row.get(0),
        name: row.get(1),
        vni: row.get::<_, i32>(2) as i64,
        subnet: row.get(3),
        gateway: row.get(4),
        dhcp_start: row.get(5),
        dhcp_end: row.get(6),
        mtu: row.get::<_, i32>(7) as i64,
        pqc_encrypted: row.get::<usize, bool>(8),
        state: row.get(9),
        created_at: row.get(10),
    }
}

fn map_firewall_rule(row: &tokio_postgres::Row) -> FirewallRule {
    FirewallRule {
        id: row.get(0),
        sg_id: row.get(1),
        direction: row.get(2),
        protocol: row.get(3),
        port_min: row.get::<_, Option<i32>>(4).map(|v| v as i64),
        port_max: row.get::<_, Option<i32>>(5).map(|v| v as i64),
        remote_sg_id: row.get(6),
        remote_cidr: row.get(7),
        action: row.get(8),
        priority: row.get::<_, i32>(9) as i64,
    }
}

fn map_sdn_port(row: &tokio_postgres::Row) -> SdnPort {
    SdnPort {
        id: row.get(0),
        network_id: row.get(1),
        vm_id: row.get(2),
        mac: row.get(3),
        ip: row.get(4),
        sg_ids: row.get(5),
        host_id: row.get(6),
        state: row.get(7),
    }
}

impl Database {
    // --- Network operations ---

    pub async fn insert_sdn_network(
        &self,
        name: &str,
        vni: i64,
        subnet: &str,
        gateway: Option<&str>,
        dhcp_start: Option<&str>,
        dhcp_end: Option<&str>,
    ) -> Result<SdnNetwork> {
        let id = uuid::Uuid::new_v4().to_string();
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO sdn_networks (id, name, vni, subnet, gateway, dhcp_start, dhcp_end) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[
                    &id,
                    &name,
                    &(vni as i32),
                    &subnet,
                    &gateway as &(dyn tokio_postgres::types::ToSql + Sync),
                    &dhcp_start as &(dyn tokio_postgres::types::ToSql + Sync),
                    &dhcp_end as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await?;
        self.get_sdn_network(&id).await
    }

    pub async fn get_sdn_network(&self, id: &str) -> Result<SdnNetwork> {
        let client = self.pool.get().await?;
        let row = client.query_one(
            "SELECT id, name, vni, subnet, gateway, dhcp_start, dhcp_end, mtu, pqc_encrypted, state, created_at \
             FROM sdn_networks WHERE id = $1",
            &[&id],
        ).await?;
        Ok(map_sdn_network(&row))
    }

    pub async fn list_sdn_networks(&self) -> Result<Vec<SdnNetwork>> {
        let client = self.pool.get().await?;
        let rows = client.query(
            "SELECT id, name, vni, subnet, gateway, dhcp_start, dhcp_end, mtu, pqc_encrypted, state, created_at \
             FROM sdn_networks ORDER BY name",
            &[],
        ).await?;
        Ok(rows.iter().map(map_sdn_network).collect())
    }

    pub async fn list_sdn_networks_paged(
        &self,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<SdnNetwork>> {
        let client = self.pool.get().await?;
        let total: i64 = client
            .query_one("SELECT COUNT(*) FROM sdn_networks", &[])
            .await?
            .get(0);
        let limit = page.limit();
        let offset = page.offset();
        let rows = client.query(
            "SELECT id, name, vni, subnet, gateway, dhcp_start, dhcp_end, mtu, pqc_encrypted, state, created_at \
             FROM sdn_networks ORDER BY name LIMIT $1 OFFSET $2",
            &[&limit, &offset],
        ).await?;
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_sdn_network).collect(),
            total,
            page,
        ))
    }

    pub async fn delete_sdn_network(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM sdn_networks WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    // --- Security Group operations ---

    pub async fn insert_security_group(
        &self,
        name: &str,
        network_id: &str,
        description: &str,
    ) -> Result<SecurityGroup> {
        let id = uuid::Uuid::new_v4().to_string();
        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO sdn_security_groups (id, name, network_id, description) VALUES ($1, $2, $3, $4)",
            &[&id, &name, &network_id, &description],
        ).await?;
        self.get_security_group(&id).await
    }

    pub async fn get_security_group(&self, id: &str) -> Result<SecurityGroup> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, name, network_id, description FROM sdn_security_groups WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(SecurityGroup {
            id: row.get(0),
            name: row.get(1),
            network_id: row.get(2),
            description: row.get(3),
        })
    }

    pub async fn list_security_groups(&self) -> Result<Vec<SecurityGroup>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, name, network_id, description FROM sdn_security_groups ORDER BY name",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| SecurityGroup {
                id: row.get(0),
                name: row.get(1),
                network_id: row.get(2),
                description: row.get(3),
            })
            .collect())
    }

    pub async fn delete_security_group(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM sdn_security_groups WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    // --- Firewall Rule operations ---

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_firewall_rule(
        &self,
        sg_id: &str,
        direction: &str,
        protocol: Option<&str>,
        port_min: Option<i64>,
        port_max: Option<i64>,
        action: &str,
        priority: i64,
    ) -> Result<FirewallRule> {
        let id = uuid::Uuid::new_v4().to_string();
        let client = self.pool.get().await?;
        let port_min_i32 = port_min.map(|v| v as i32);
        let port_max_i32 = port_max.map(|v| v as i32);
        client.execute(
            "INSERT INTO sdn_rules (id, sg_id, direction, protocol, port_min, port_max, action, priority) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[&id, &sg_id, &direction,
              &protocol as &(dyn tokio_postgres::types::ToSql + Sync),
              &port_min_i32 as &(dyn tokio_postgres::types::ToSql + Sync),
              &port_max_i32 as &(dyn tokio_postgres::types::ToSql + Sync),
              &action, &(priority as i32)],
        ).await?;
        self.get_firewall_rule(&id).await
    }

    pub async fn get_firewall_rule(&self, id: &str) -> Result<FirewallRule> {
        let client = self.pool.get().await?;
        let row = client.query_one(
            "SELECT id, sg_id, direction, protocol, port_min, port_max, remote_sg_id, remote_cidr, action, priority \
             FROM sdn_rules WHERE id = $1",
            &[&id],
        ).await?;
        Ok(map_firewall_rule(&row))
    }

    pub async fn list_firewall_rules_for_sg(&self, sg_id: &str) -> Result<Vec<FirewallRule>> {
        let client = self.pool.get().await?;
        let rows = client.query(
            "SELECT id, sg_id, direction, protocol, port_min, port_max, remote_sg_id, remote_cidr, action, priority \
             FROM sdn_rules WHERE sg_id = $1 ORDER BY priority DESC",
            &[&sg_id],
        ).await?;
        Ok(rows.iter().map(map_firewall_rule).collect())
    }

    pub async fn delete_firewall_rule(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM sdn_rules WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    // --- Port operations ---

    pub async fn insert_sdn_port(
        &self,
        network_id: &str,
        vm_id: &str,
        mac: &str,
        ip: Option<&str>,
        host_id: &str,
    ) -> Result<SdnPort> {
        let id = uuid::Uuid::new_v4().to_string();
        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO sdn_ports (id, network_id, vm_id, mac, ip, host_id) VALUES ($1, $2, $3, $4, $5, $6)",
            &[&id, &network_id, &vm_id, &mac,
              &ip as &(dyn tokio_postgres::types::ToSql + Sync),
              &host_id],
        ).await?;
        self.get_sdn_port(&id).await
    }

    pub async fn get_sdn_port(&self, id: &str) -> Result<SdnPort> {
        let client = self.pool.get().await?;
        let row = client.query_one(
            "SELECT id, network_id, vm_id, mac, ip, sg_ids, host_id, state FROM sdn_ports WHERE id = $1",
            &[&id],
        ).await?;
        Ok(map_sdn_port(&row))
    }

    pub async fn list_sdn_ports(&self) -> Result<Vec<SdnPort>> {
        let client = self.pool.get().await?;
        let rows = client.query(
            "SELECT id, network_id, vm_id, mac, ip, sg_ids, host_id, state FROM sdn_ports ORDER BY vm_id",
            &[],
        ).await?;
        Ok(rows.iter().map(map_sdn_port).collect())
    }

    pub async fn list_sdn_ports_for_network(&self, network_id: &str) -> Result<Vec<SdnPort>> {
        let client = self.pool.get().await?;
        let rows = client.query(
            "SELECT id, network_id, vm_id, mac, ip, sg_ids, host_id, state FROM sdn_ports WHERE network_id = $1",
            &[&network_id],
        ).await?;
        Ok(rows.iter().map(map_sdn_port).collect())
    }

    pub async fn delete_sdn_port(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM sdn_ports WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    // --- SDN Status ---

    pub async fn get_sdn_status(&self) -> Result<SdnStatus> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM sdn_networks", &[])
            .await?;
        let nets: i64 = row.get(0);
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM sdn_networks WHERE state = 'active'",
                &[],
            )
            .await?;
        let active: i64 = row.get(0);
        let row = client
            .query_one("SELECT COUNT(*) FROM sdn_ports", &[])
            .await?;
        let ports: i64 = row.get(0);
        let row = client
            .query_one("SELECT COUNT(*) FROM sdn_security_groups", &[])
            .await?;
        let sgs: i64 = row.get(0);
        let row = client
            .query_one("SELECT COUNT(*) FROM sdn_tunnels WHERE state = 'up'", &[])
            .await?;
        let tunnels: i64 = row.get(0);
        Ok(SdnStatus {
            networks_total: nets,
            networks_active: active,
            ports_total: ports,
            security_groups_total: sgs,
            tunnels_up: tunnels,
        })
    }

    /// Get used IPs for a network (for IPAM allocation).
    pub async fn get_used_ips_for_network(&self, network_id: &str) -> Result<Vec<String>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT ip FROM sdn_ports WHERE network_id = $1 AND ip IS NOT NULL",
                &[&network_id],
            )
            .await?;
        Ok(rows.iter().map(|row| row.get::<usize, String>(0)).collect())
    }
}
