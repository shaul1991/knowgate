"""Contracts of the closed improvement loop: `types` holds the values, `policy` decides what may happen to them.

Core only. The stores, signal queries and the code that applies a change belong to ops modules, which import these
two directly; nothing is re-exported here.
"""
