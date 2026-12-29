# Web traffic

Use when a case groups web requests that a server refused or answered.

- Read the method, path and response status in the evidence line.
- A refused request (403 or 404) did no harm. A successful request followed by new files in the web root needs a look.
- Check whether the source is one of your own scanners or monitors.
- Look for repeated paths that match a known application or plugin problem.
- Use 24 hours of context; one probe is usually noise.
- If the request succeeded, read the application log before closing the case.
