# Two executors and the last unit

Run `python3 replay.py` with Python 3.11 or later. Both executors use one
grant in one window with one unit left. One distinct acceptance spends a unit.
The labels in a row stand for authenticated observations. The same occurrence
ID is globally stable across witnesses. R denotes the same request bytes.

The two partial views are individually inconclusive. Together they show two
accepted occurrences and prove excess even without a completeness claim.
A second observation of one occurrence consumes no additional unit. Two
different requests under one occurrence ID invalidate the identity assumption.
A refused attempt costs nothing under this particular accounting policy.

Only a view stipulated complete for this grant, window and all executors can
support a positive within-limit result. The examples distinguish counting
from prevention. A record of a refusal does not prove that the system always
serializes concurrent uses. No actual concurrency, reservation protocol,
signature check or proof of completeness is simulated here.
