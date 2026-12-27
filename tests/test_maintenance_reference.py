"""Restore drill reference counts come from the dump, not from the moving live tables."""
import json

from alderson_fleet.manager import maintenance


def test_recorded_counts_only_for_the_same_dump(store):
    store.set_meta("last_backup_counts", json.dumps({"file": "/var/backups/x.dump", "counts": {"alerts": 3, "events": 9}}))
    assert maintenance._recorded_counts(store, "/var/backups/x.dump") == {"alerts": 3, "events": 9}
    assert maintenance._recorded_counts(store, "/var/backups/other.dump") == {}


def test_recorded_counts_ignores_missing_or_broken_meta(store):
    assert maintenance._recorded_counts(store, "/var/backups/x.dump") == {}
    store.set_meta("last_backup_counts", "not json")
    assert maintenance._recorded_counts(store, "/var/backups/x.dump") == {}
