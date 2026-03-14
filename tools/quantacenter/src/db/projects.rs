// ===========================================================================
// QuantaCenter Project / Multi-Tenancy Database Operations
// File: tools/quantacenter/src/db/projects.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 5A: Projects (tenants) with membership and per-project roles.
// Every resource (VM, disk, network, etc.) belongs to exactly one project.
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateProject {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateProject {
    pub name: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectMember {
    pub project_id: String,
    pub user_id: String,
    pub username: String,
    pub role: String,       // owner, admin, member, viewer
    pub added_at: String,
}

#[derive(Debug, Deserialize)]
pub struct AddMember {
    pub user_id: String,
    #[serde(default = "default_member_role")]
    pub role: String,
}

fn default_member_role() -> String {
    "member".to_string()
}

/// Summary of a project with member/resource counts.
#[derive(Debug, Serialize)]
pub struct ProjectSummary {
    #[serde(flatten)]
    pub project: Project,
    pub member_count: i64,
    pub vm_count: i64,
}

// ---------------------------------------------------------------------------
// Project CRUD
// ---------------------------------------------------------------------------

impl Database {
    /// Create a new project.
    pub fn insert_project(&self, id: &str, req: &CreateProject, created_by: &str) -> Result<Project> {
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO projects (id, name, description, created_by) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![id, req.name, req.description, created_by],
            )?;
        }
        // Add creator as owner
        let _ = self.add_project_member(id, created_by, "owner");
        self.get_project(id)
    }

    /// Get a project by ID.
    pub fn get_project(&self, id: &str) -> Result<Project> {
        let conn = self.conn();
        let project = conn.query_row(
            "SELECT id, name, description, enabled, created_by, created_at, updated_at \
             FROM projects WHERE id = ?1",
            [id],
            |row| {
                Ok(Project {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    description: row.get(2)?,
                    enabled: row.get::<_, i64>(3)? != 0,
                    created_by: row.get(4)?,
                    created_at: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            },
        )?;
        Ok(project)
    }

    /// Get a project by name.
    pub fn get_project_by_name(&self, name: &str) -> Result<Option<Project>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, description, enabled, created_by, created_at, updated_at \
             FROM projects WHERE name = ?1",
        )?;
        let mut rows = stmt.query([name])?;
        match rows.next()? {
            Some(row) => Ok(Some(Project {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                enabled: row.get::<_, i64>(3)? != 0,
                created_by: row.get(4)?,
                created_at: row.get(5)?,
                updated_at: row.get(6)?,
            })),
            None => Ok(None),
        }
    }

    /// List all projects (admin view).
    pub fn list_projects(&self) -> Result<Vec<Project>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, description, enabled, created_by, created_at, updated_at \
             FROM projects ORDER BY name",
        )?;
        let projects = stmt
            .query_map([], |row| {
                Ok(Project {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    description: row.get(2)?,
                    enabled: row.get::<_, i64>(3)? != 0,
                    created_by: row.get(4)?,
                    created_at: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(projects)
    }

    /// List projects that a specific user has access to.
    pub fn list_projects_for_user(&self, user_id: &str) -> Result<Vec<Project>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT p.id, p.name, p.description, p.enabled, p.created_by, p.created_at, p.updated_at \
             FROM projects p \
             INNER JOIN project_members pm ON p.id = pm.project_id \
             WHERE pm.user_id = ?1 AND p.enabled = 1 \
             ORDER BY p.name",
        )?;
        let projects = stmt
            .query_map([user_id], |row| {
                Ok(Project {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    description: row.get(2)?,
                    enabled: row.get::<_, i64>(3)? != 0,
                    created_by: row.get(4)?,
                    created_at: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(projects)
    }

    /// Update a project.
    pub fn update_project(&self, id: &str, req: &UpdateProject) -> Result<Project> {
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();

        if let Some(ref name) = req.name {
            conn.execute(
                "UPDATE projects SET name = ?1, updated_at = ?2 WHERE id = ?3",
                rusqlite::params![name, now, id],
            )?;
        }
        if let Some(ref desc) = req.description {
            conn.execute(
                "UPDATE projects SET description = ?1, updated_at = ?2 WHERE id = ?3",
                rusqlite::params![desc, now, id],
            )?;
        }
        if let Some(enabled) = req.enabled {
            conn.execute(
                "UPDATE projects SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
                rusqlite::params![enabled as i64, now, id],
            )?;
        }
        drop(conn);
        self.get_project(id)
    }

    /// Delete a project. Returns true if a row was deleted.
    pub fn delete_project(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM projects WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    /// Check if a user is a member of a project (any role).
    pub fn is_project_member(&self, project_id: &str, user_id: &str) -> Result<bool> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM project_members WHERE project_id = ?1 AND user_id = ?2",
            rusqlite::params![project_id, user_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Get a user's role within a project. Returns None if not a member.
    pub fn get_project_member_role(&self, project_id: &str, user_id: &str) -> Result<Option<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT role FROM project_members WHERE project_id = ?1 AND user_id = ?2",
        )?;
        let mut rows = stmt.query(rusqlite::params![project_id, user_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    // -----------------------------------------------------------------------
    // Member management
    // -----------------------------------------------------------------------

    /// Add a user to a project with the given role.
    pub fn add_project_member(&self, project_id: &str, user_id: &str, role: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT OR REPLACE INTO project_members (project_id, user_id, role) VALUES (?1, ?2, ?3)",
            rusqlite::params![project_id, user_id, role],
        )?;
        Ok(())
    }

    /// Remove a user from a project. Returns true if a row was deleted.
    pub fn remove_project_member(&self, project_id: &str, user_id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute(
            "DELETE FROM project_members WHERE project_id = ?1 AND user_id = ?2",
            rusqlite::params![project_id, user_id],
        )?;
        Ok(rows > 0)
    }

    /// List all members of a project (with username from JOIN).
    pub fn list_project_members(&self, project_id: &str) -> Result<Vec<ProjectMember>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT pm.project_id, pm.user_id, u.username, pm.role, pm.added_at \
             FROM project_members pm \
             INNER JOIN users u ON pm.user_id = u.id \
             WHERE pm.project_id = ?1 \
             ORDER BY pm.role, u.username",
        )?;
        let members = stmt
            .query_map([project_id], |row| {
                Ok(ProjectMember {
                    project_id: row.get(0)?,
                    user_id: row.get(1)?,
                    username: row.get(2)?,
                    role: row.get(3)?,
                    added_at: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(members)
    }

    /// Count members in a project.
    pub fn count_project_members(&self, project_id: &str) -> Result<i64> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM project_members WHERE project_id = ?1",
            [project_id],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    // -----------------------------------------------------------------------
    // Bootstrap & project-scoped queries
    // -----------------------------------------------------------------------

    /// Create the default project on first run if none exist.
    /// Returns the project ID if created, None if projects already exist.
    pub fn bootstrap_default_project(&self, admin_user_id: &str) -> Result<Option<String>> {
        let conn = self.conn();
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM projects", [], |row| row.get(0))?;
        if count > 0 {
            return Ok(None);
        }
        drop(conn);

        let id = "default".to_string();
        self.insert_project(
            &id,
            &CreateProject {
                name: "default".to_string(),
                description: "Default project for all resources".to_string(),
            },
            admin_user_id,
        )?;

        // Assign all existing unscoped resources to the default project
        let conn = self.conn();
        let _ = conn.execute("UPDATE vms SET project_id = 'default' WHERE project_id IS NULL", []);
        let _ = conn.execute("UPDATE disks SET project_id = 'default' WHERE project_id IS NULL", []);
        let _ = conn.execute("UPDATE stacks SET project_id = 'default' WHERE project_id IS NULL", []);
        let _ = conn.execute("UPDATE san_volumes SET project_id = 'default' WHERE project_id IS NULL", []);
        let _ = conn.execute("UPDATE sdn_networks SET project_id = 'default' WHERE project_id IS NULL", []);
        let _ = conn.execute("UPDATE images SET project_id = 'default' WHERE project_id IS NULL", []);

        Ok(Some(id))
    }

    /// Count VMs in a project (for summary).
    pub fn count_project_vms(&self, project_id: &str) -> Result<i64> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM vms WHERE project_id = ?1",
            [project_id],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    /// Get project summary (with member and VM counts).
    pub fn get_project_summary(&self, id: &str) -> Result<ProjectSummary> {
        let project = self.get_project(id)?;
        let member_count = self.count_project_members(id)?;
        let vm_count = self.count_project_vms(id)?;
        Ok(ProjectSummary {
            project,
            member_count,
            vm_count,
        })
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Valid project membership roles.
pub const VALID_PROJECT_ROLES: &[&str] = &["owner", "admin", "member", "viewer"];

/// Project role hierarchy for permission checks.
pub fn project_role_level(role: &str) -> u8 {
    match role {
        "owner" => 4,
        "admin" => 3,
        "member" => 2,
        "viewer" => 1,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> Database {
        let db = Database::open_in_memory().expect("Failed to open test database");
        // Create a test user for foreign key constraints
        use crate::db::users::CreateUser;
        db.insert_user(
            "user-1",
            &CreateUser {
                username: "admin".to_string(),
                password: "testpass123".to_string(),
                email: None,
                role: "admin".to_string(),
            },
        )
        .unwrap();
        db.insert_user(
            "user-2",
            &CreateUser {
                username: "operator".to_string(),
                password: "testpass456".to_string(),
                email: None,
                role: "operator".to_string(),
            },
        )
        .unwrap();
        db
    }

    #[test]
    fn test_create_and_get_project() {
        let db = test_db();
        let project = db
            .insert_project(
                "proj-1",
                &CreateProject {
                    name: "my-project".to_string(),
                    description: "Test project".to_string(),
                },
                "user-1",
            )
            .unwrap();

        assert_eq!(project.id, "proj-1");
        assert_eq!(project.name, "my-project");
        assert_eq!(project.description, "Test project");
        assert!(project.enabled);
        assert_eq!(project.created_by, Some("user-1".to_string()));

        // Creator is automatically owner
        let role = db.get_project_member_role("proj-1", "user-1").unwrap();
        assert_eq!(role, Some("owner".to_string()));
    }

    #[test]
    fn test_get_project_by_name() {
        let db = test_db();
        db.insert_project(
            "proj-1",
            &CreateProject {
                name: "alpha".to_string(),
                description: "".to_string(),
            },
            "user-1",
        )
        .unwrap();

        let found = db.get_project_by_name("alpha").unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, "proj-1");

        let missing = db.get_project_by_name("nonexistent").unwrap();
        assert!(missing.is_none());
    }

    #[test]
    fn test_list_projects() {
        let db = test_db();
        db.insert_project(
            "proj-1",
            &CreateProject { name: "bravo".to_string(), description: "".to_string() },
            "user-1",
        ).unwrap();
        db.insert_project(
            "proj-2",
            &CreateProject { name: "alpha".to_string(), description: "".to_string() },
            "user-1",
        ).unwrap();

        let all = db.list_projects().unwrap();
        assert_eq!(all.len(), 2);
        // Ordered by name
        assert_eq!(all[0].name, "alpha");
        assert_eq!(all[1].name, "bravo");
    }

    #[test]
    fn test_list_projects_for_user() {
        let db = test_db();
        db.insert_project(
            "proj-1",
            &CreateProject { name: "user1-project".to_string(), description: "".to_string() },
            "user-1",
        ).unwrap();
        db.insert_project(
            "proj-2",
            &CreateProject { name: "user2-project".to_string(), description: "".to_string() },
            "user-2",
        ).unwrap();

        // user-1 is owner of proj-1 only
        let user1_projects = db.list_projects_for_user("user-1").unwrap();
        assert_eq!(user1_projects.len(), 1);
        assert_eq!(user1_projects[0].name, "user1-project");

        // Add user-1 to proj-2
        db.add_project_member("proj-2", "user-1", "member").unwrap();
        let user1_projects = db.list_projects_for_user("user-1").unwrap();
        assert_eq!(user1_projects.len(), 2);
    }

    #[test]
    fn test_update_project() {
        let db = test_db();
        db.insert_project(
            "proj-1",
            &CreateProject { name: "old-name".to_string(), description: "old".to_string() },
            "user-1",
        ).unwrap();

        let updated = db.update_project("proj-1", &UpdateProject {
            name: Some("new-name".to_string()),
            description: Some("new desc".to_string()),
            enabled: None,
        }).unwrap();

        assert_eq!(updated.name, "new-name");
        assert_eq!(updated.description, "new desc");
        assert!(updated.enabled);
    }

    #[test]
    fn test_delete_project() {
        let db = test_db();
        db.insert_project(
            "proj-1",
            &CreateProject { name: "doomed".to_string(), description: "".to_string() },
            "user-1",
        ).unwrap();

        assert!(db.delete_project("proj-1").unwrap());
        assert!(!db.delete_project("proj-1").unwrap()); // already deleted
    }

    #[test]
    fn test_member_management() {
        let db = test_db();
        db.insert_project(
            "proj-1",
            &CreateProject { name: "team".to_string(), description: "".to_string() },
            "user-1",
        ).unwrap();

        // user-1 is already owner from creation
        assert!(db.is_project_member("proj-1", "user-1").unwrap());
        assert!(!db.is_project_member("proj-1", "user-2").unwrap());

        // Add user-2 as viewer
        db.add_project_member("proj-1", "user-2", "viewer").unwrap();
        assert!(db.is_project_member("proj-1", "user-2").unwrap());
        assert_eq!(
            db.get_project_member_role("proj-1", "user-2").unwrap(),
            Some("viewer".to_string())
        );

        // List members
        let members = db.list_project_members("proj-1").unwrap();
        assert_eq!(members.len(), 2);

        // Remove user-2
        assert!(db.remove_project_member("proj-1", "user-2").unwrap());
        assert!(!db.is_project_member("proj-1", "user-2").unwrap());
        assert_eq!(db.count_project_members("proj-1").unwrap(), 1);
    }

    #[test]
    fn test_duplicate_project_name_rejected() {
        let db = test_db();
        db.insert_project(
            "proj-1",
            &CreateProject { name: "unique".to_string(), description: "".to_string() },
            "user-1",
        ).unwrap();

        let result = db.insert_project(
            "proj-2",
            &CreateProject { name: "unique".to_string(), description: "".to_string() },
            "user-1",
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_bootstrap_default_project() {
        let db = test_db();

        // First call creates default project
        let result = db.bootstrap_default_project("user-1").unwrap();
        assert_eq!(result, Some("default".to_string()));

        // Second call is a no-op
        let result = db.bootstrap_default_project("user-1").unwrap();
        assert_eq!(result, None);

        // Default project exists
        let project = db.get_project("default").unwrap();
        assert_eq!(project.name, "default");

        // user-1 is owner
        let role = db.get_project_member_role("default", "user-1").unwrap();
        assert_eq!(role, Some("owner".to_string()));
    }

    #[test]
    fn test_project_summary() {
        let db = test_db();
        db.insert_project(
            "proj-1",
            &CreateProject { name: "summary-test".to_string(), description: "".to_string() },
            "user-1",
        ).unwrap();

        let summary = db.get_project_summary("proj-1").unwrap();
        assert_eq!(summary.project.name, "summary-test");
        assert_eq!(summary.member_count, 1); // creator is owner
        assert_eq!(summary.vm_count, 0);
    }

    #[test]
    fn test_project_role_hierarchy() {
        assert!(project_role_level("owner") > project_role_level("admin"));
        assert!(project_role_level("admin") > project_role_level("member"));
        assert!(project_role_level("member") > project_role_level("viewer"));
        assert!(project_role_level("viewer") > project_role_level("unknown"));
    }
}
