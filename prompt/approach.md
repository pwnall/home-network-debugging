# High-Level Approach to Network Troubleshooting

## Methodology for Investigation

Follow these steps when diagnosing issues:

1. **Review Existing Analyses:** Consult the documents in `docs/*-analysis.md` to understand the current state and previous findings.
2. **Understand Custom Utilities:** Read the README files for the Rust-based utilities developed for this project. These tools encapsulate domain-specific logic.
3. **Consult Vendor Documentation:** Review relevant sections of the manuals located in `docs/*-manual/`.
4. **Prioritize Custom Tools:** Prefer the provided Rust utilities over generic command-line networking tools (e.g., `tcpdump`, `curl`) when possible.
5. **Extend Tools as Needed:** If a lower-level command-line tool is required, consider extending the corresponding Rust utility with the missing functionality. Validate that the new Rust implementation meets your requirements.
6. **Check the Primary Host First:** Run `host-network health`. A measurement is worth nothing if packets take another way than you think.
7. **Measure Call Quality:** Use `crates/meet-workload` to reproduce and compare the quality of video calls, before and after each change.
8. **Document Findings:** Continuously update the analysis documents as you uncover new information.

## Privileged Tools

Some tools need root-like capabilities, for example to capture packets. Run them through
`crates/dev-runner`, which is blessed once with `just bless-dev-runner`. Do not run `setcap` on a tool
directly, and do not ask for a sudo password after each build. See
`crates/dev-runner/README.md`.

## Methodology for Tool Development

Follow these steps when extending the Rust-based configuration and diagnostic tools:

1. **Review Existing Analyses:** Consult the documents in `docs/*-analysis.md` for context.
2. **Consult Vendor Documentation:** Read relevant sections of the hardware manuals in `docs/*-manual/`.
3. **Implement Feature Enhancements:** Add the missing functionality by expanding on the existing codebase. Avoid replacing existing, working functionality unless necessary.
4. **Add Unit Tests:** Implement comprehensive unit tests to verify the behavior and document your understanding of the system.
5. **Validate Against Hardware:** Run the modified tool against the actual networking equipment to ensure it behaves as intended in a live environment. See below.
6. **Update Documentation:** Revise the tool's README, inline comments, and command-line help text to reflect the new functionality.
7. **Synchronize Analysis Documents:** Update the analysis documentation if your findings contradict or expand upon the existing information.

Every commit has to pass `just check`. Write tests for what was learned from the hardware, so that the next
change does not have to learn it again.

## Testing Against Live Hardware

The equipment is in use, and an AI agent's own Internet access goes through it. Somebody has to walk over to
fix what cannot be reached any more. `crates/att-bgw320-config/README.md` and
`crates/trendnet-teg3102ws-config/README.md` have full examples of the following.

1. **Go from harmless to risky:** tests against a fake device, parsers against captured output, reading from
   the device, changing settings that do nothing, and only then what interrupts the network.
2. **Never run a command that can change a device just to see whether its arguments parse.** Use a unit test,
   or a fake device on the loopback interface.
3. **Save all settings first**, and compare them afterwards from a new session. Do not trust a device's
   "saved" message, nor the session that made the change. Compare more than what the test is about, also after
   tests that should be harmless: one that only touched its own profile made other software rewrite files of the
   system (`crates/host-network/README.md`).
4. **Put the old value back before judging the result** of a test.
5. **Guard risky changes** with something that runs locally and undoes them when the connection fails, and
   that does not need the Internet. Run it in the background. Test that it survives what it is for: no
   connection, no terminal, nobody reading its output, and a device that answers with errors.
6. **Check the effect of a change, not only that the network still works**, and keep checking for as long as
   the equipment needs to settle.
7. **Learn limits by accident only once:** when a device does something unexpected, write it down in
   `docs/*-analysis.md`, and make the fake device do the same.
8. **Ask the user** when a change is likely to need a rescue, and say what they would have to do. Missing
   out on an improvement is worse than asking for help now and then.
9. **Keep captured data private.** It goes to `data/`, which is ignored by Git as a whole. Tests use made-up
   values.
