"""One source cohort for the S03 inventory, mapping and fresh process controls."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CURRENT = ROOT/'evidence/s03/current-refresh-4ca5ab89'
INVENTORY = CURRENT/'inventory.json.gz'
ORDINARY = CURRENT/'multi-interface-udp.json'
