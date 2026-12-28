# A late response after a retry

A first attempt timed out. A separate reconciliation allowed a retry. The two
attempts use identical request bytes, represented here by the same label R.
The receiver now observes a success report. Can it close the current attempt?

Run `python3 replay.py` with Python 3.11 or later. Each input stipulates a
complete list of attempts in scope, unique occurrence IDs and a trusted
response reporter. Only authenticated response fields are supplied.

Match the request label first. If an occurrence ID is present on the response,
require that ID too. The timestamp of arrival does not select an occurrence.
Apply a success only to a uniquely identified current attempt. Preserve a late
success as evidence about the earlier attempt and reconcile possible duplicate
effects separately. The cases do not establish how many effects occurred.

The first two cases change only the attempt ID on the response. The third drops
that ID. The fourth supplies the correct ID with a different request. This is
a retry of one step, distinct from two steps in an approved plan.
