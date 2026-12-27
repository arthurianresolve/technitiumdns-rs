"""One source cohort for the S03 inventory, mapping and fresh process controls."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREVIOUS = ROOT/'evidence/s03/current-refresh-875966b3'
CURRENT = ROOT/'evidence/s03/current-refresh-06127c1f'
INVENTORY = CURRENT/'inventory.json.gz'
ORDINARY = CURRENT/'multi-interface-udp.json'
