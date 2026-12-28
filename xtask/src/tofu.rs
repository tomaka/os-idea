use std::{path::Path, process};

/// Runs OpenTofu with the given arguments on the configuration found in `deploy/scaleway`.
///
/// The standard input and outputs are inherited, as OpenTofu asks the user for a confirmation and
/// for the variables that aren't in `terraform.tfvars`.
///
/// If OpenTofu can't be started or fails, prints an error if necessary and exits the current
/// process.
pub fn run(project_root: &Path, args: &[&str]) {
    let mut chdir = std::ffi::OsString::from("-chdir=");
    chdir.push(project_root.join("deploy").join("scaleway"));

    match process::Command::new("tofu").arg(chdir).args(args).status() {
        Ok(status) if status.success() => {}
        // OpenTofu has already printed what went wrong.
        Ok(status) => process::exit(status.code().unwrap_or(1)),
        Err(err) => {
            eprintln!(
                "Failed to start `tofu`: {err}. OpenTofu can be installed by following \
                 <https://opentofu.org/docs/intro/install/>."
            );
            process::exit(1);
        }
    }
}
