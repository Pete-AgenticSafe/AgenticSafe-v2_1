"""BIS v2 — Behavioral Identity System (engine-native module).

Portal14 build target. Reads agent_events from BigQuery, writes signatures /
baselines / evidence to agenticsafe-pg. Cloud Scheduler-fired tick per env.
See BIS_v2_Design.md for full architecture.
"""
