"""Responder: the third head of the Kraken.

Planning and execution are separate modules on purpose. Nothing in plan.py
can reach a cluster, so it can be run against real verdicts on a laptop with
no credentials and no risk.
"""