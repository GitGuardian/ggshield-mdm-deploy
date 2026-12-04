# Microsoft Intune

Use [ggshield-intune-deploy.ps1](ggshield-intune-deploy.ps1) as an Intune platform script for Windows x64 workstations. It runs in the signed-in user's session with Windows PowerShell 5.1 and needs no administrator privileges. It installs Git for Windows through `winget` if Git is missing. If App Installer is unavailable, deploy Git first.

The script verifies the official Windows release ZIP against the GitHub asset's SHA-256 digest and checks the ggshield executables' Authenticode signatures before running them. It installs ggshield in `%LOCALAPPDATA%\Programs\ggshield\bin`, adds the folder to the user PATH, and installs and enables the `machine_scan` plugin. It also sets up a user-global Git pre-commit hook and the selected AI assistant hooks. The installation path stays the same across upgrades so the assistant hooks continue to work. A system-wide installation on the machine PATH takes precedence in new terminals and triggers a warning in the deployment log.

## Configure the script

Edit the configuration block in your deployment copy before uploading it. Intune platform scripts run without arguments.

| Setting            | Value                                                                                                                                                                                                                  |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `$GgToken`         | Supply a dedicated service account token with the `scan` scope if `machine_scan` needs to be installed or repaired. The repository copy ships with this field blank.                                                   |
| `$Instance`        | Set the HTTPS dashboard URL for EU SaaS (`https://dashboard.eu1.gitguardian.com`) or self-hosted GitGuardian. A blank value retains the user's ggshield configuration and uses US SaaS for the plugin download.        |
| `$GgshieldVersion` | Set an exact release such as `1.57.0` or `v1.57.0`. The minimum is `1.55.0`. A blank value keeps a supported installation already managed by this script and downloads the latest release when installation is needed. |
| `$RequireLogin`    | Set to `$true` to defer pre-commit hook installation until ggshield can authenticate. The default is `$false`.                                                                                                         |
| `$AiAgents`        | Use a space- or comma-separated list. The default is `claude-code codex copilot cursor vscode vibe junie kiro`. Set to `'none'` to skip AI hook setup.                                                                 |

Intune stages the configured script on recipient devices, and PowerShell script block logging can capture its contents. Treat any token embedded in the upload as distributed to the targeted users. The script passes the token through the process environment only during plugin installation and suppresses that command's output.

## Upload and assign

1. In the Intune admin center, go to **Devices > Scripts and remediations > Platform scripts > Add > Windows 10 and later**.
2. Upload the configured PowerShell script and set these policy options.

   | Option                                          | Value                                                                                                                               |
   | ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
   | Run this script using the logged on credentials | **Yes**                                                                                                                             |
   | Run script in 64-bit PowerShell host            | **Yes**                                                                                                                             |
   | Enforce script signature check                  | **No** for the unsigned copy. Sign the configured copy with a certificate trusted by your endpoints if the policy requires **Yes**. |

3. Assign the policy to the Microsoft Entra user groups receiving the deployment. Check **Monitor > User status** for results. Large rollouts behind a shared egress IP can hit GitHub's unauthenticated release API rate limit. Stagger assignments when needed.

See the [Intune platform script documentation](https://learn.microsoft.com/en-us/intune/device-management/tools/run-powershell-scripts-windows) for policy and run status details.

## Sign developers in

Hooks scan using the developer's credentials. Have each developer run `ggshield auth login` and pass `--instance <dashboard-url>` for EU SaaS or self-hosted GitGuardian. The global pre-commit hook can block commits before sign-in. AI hooks warn and allow the action through before sign-in.

The script appends ggshield to an existing shell pre-commit hook in an absolute global `core.hooksPath` and normalizes its line endings for Git Bash. An existing non-shell hook or a relative global `core.hooksPath` can require manual configuration. A repository-specific `core.hooksPath` can override the global setting.

If `$RequireLogin` defers setup, change the Intune script or policy after the developer signs in to trigger another run.

## Verify deployment

In a new PowerShell window under the user's account, run `ggshield --version` and `ggshield plugin list`. Verify that `machine_scan` is enabled. Deployment logs are in `%LOCALAPPDATA%\ggshield-intune\deploy.log`.

| Exit code | Meaning                                                                     |
| --------- | --------------------------------------------------------------------------- |
| `0`       | Success. Pre-commit hook installation can be deferred by `$RequireLogin`.   |
| `1`       | Missing or invalid setting, overlapping deployment, or an unexpected error. |
| `2`       | The script ran as SYSTEM.                                                   |
| `3`       | Git installation failed.                                                    |
| `4`       | ggshield installation or verification failed.                               |
| `5`       | `machine_scan` setup failed.                                                |
| `6`       | Git pre-commit hook setup failed.                                           |
| `7`       | AI hook configuration failed for one or more assistants.                    |
