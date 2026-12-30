package repositories

// groupGrants ist die EINZIGE Stelle, an der aus Gruppen-Zuordnungen
// Benutzer je Server werden: eine Zeile je Linux-Benutzer, Gruppe und
// Mitglieds-Server. Jede Abfrage, die Benutzer eines Servers oder Server
// eines Benutzers über Gruppen auflöst, liest von hier.
//
// Die Ausnahme gilt damit überall gleich: Solange die Freigabe eines Admins
// fehlt (Server.SystemUsersPending), zählt die System-Gruppe nicht.
const groupGrants = `(SELECT glu.linux_user_id, glu.profile_id, sgs.server_id,
	       sg.id AS group_id, sg.priority
	  FROM server_group_linux_users glu
	  JOIN server_group_servers sgs ON sgs.server_group_id = glu.server_group_id
	  JOIN server_groups sg ON sg.id = glu.server_group_id
	  JOIN servers s ON s.id = sgs.server_id
	 WHERE NOT (sg.is_system AND COALESCE(s.system_users_pending, false))) AS grants`
