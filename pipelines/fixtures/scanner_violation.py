"""DELIBERATE scanner canaries. Values are not accepted by any real service."""
import subprocess

SYNTHETIC_SECRET = "LAB_SYNTHETIC_TOKEN_0123456789abcdefghijklmnop"
subprocess.run("echo synthetic-fixture-only", shell=True, check=True)
