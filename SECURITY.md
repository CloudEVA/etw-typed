# Security

Report a vulnerability with the "Report a vulnerability" button under this repository's Security tab. The report stays private until a fix is out. Please do not open a public issue for it.

Only the latest release gets fixes.

Worth a report:

- a payload that makes a parser panic, read out of bounds or return values from the wrong fields
- a command line that stays in memory in a place the README does not list
- a session that is started, replaced or left running in a way the documentation does not describe

The limits in the README are known and are not vulnerabilities. A limit that is wrong or missing is worth a report.
