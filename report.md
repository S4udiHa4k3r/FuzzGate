# FuzzGate report

target: `parser_harness.exe`
unique crashes: **1**

| crash | signature | artifact | dupes | minimized |
|-------|-----------|----------|-------|-----------|
| stack-buffer-overflow | `fg_parse(unsigned > main > __tmainCRTStartup` | `crash_000_11560052` | 23 | `-` |
