// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    onesay_agent_desktop::run();
}
