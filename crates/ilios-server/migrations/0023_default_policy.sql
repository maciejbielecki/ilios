-- A fresh installation notifies about what matters as soon as a channel is
-- added to this policy. An installation that has users, agents or policies is
-- left as it is.
INSERT INTO notification_policies (id, name, triggers, min_severity)
SELECT gen_random_uuid(), 'Important alerts', '{incident_created,incident_escalated,agent_offline,system_health}', 2
 WHERE NOT EXISTS (SELECT 1 FROM users)
   AND NOT EXISTS (SELECT 1 FROM agents)
   AND NOT EXISTS (SELECT 1 FROM notification_policies)
   AND NOT EXISTS (SELECT 1 FROM notification_channels);
