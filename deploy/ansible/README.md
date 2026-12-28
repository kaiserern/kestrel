# Ansible deployment notes

`site.yml` expects the code checkout to exist on the Ansible controller and stages it under
`/opt/alderson-fleet` on manager nodes via `ansible.builtin.copy`. Define the secret DSN and
admin password in Ansible Vault; do not put real credentials in inventory or `group_vars`.

Extra `manager.env` keys (HTTPS, notifications) go in `aldfleet_extra_env`; the playbook rewrites the file:

```yaml
aldfleet_extra_env:
  ALDFLEET_COOKIE_SECURE: "1"
  ALDFLEET_DASHBOARD_URL: https://fleet.office.internal
```

Example:

```bash
ansible-playbook -i inventory.ini site.yml --ask-vault-pass
```

This playbook installs and starts only the manager. Agent installs are one-time enrollment
operations with a per-host token; run `deploy/install-agent.sh` on each host or write a
separate per-host play after confirming your host inventory and CA trust. The token must not
be shared across hosts because enrollment is single-use.

Catatan: playbook ini belum dijalankan di Ansible target mana pun (ansible tidak terpasang di VM dev); jalur shell install-manager.sh/install-agent.sh yang sudah diuji end-to-end.
