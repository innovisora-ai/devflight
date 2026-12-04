"""A deterministic fictional example; never inspects the host or calls AWS."""

from devflight.models import Finding, Report, Tool


def demo_report() -> Report:
    return Report(
        "Linux",
        "x86_64",
        scope="fictional-demo",
        tools=[
            Tool("git", "installed", "2.47.1", "/usr/bin/git"),
            Tool("python", "installed", "3.10.16", "/usr/bin/python3"),
            Tool("node", "installed", "20.18.0", "/usr/bin/node"),
            Tool("pnpm", "missing"),
        ],
        findings=[
            Finding(
                "requirement.pyproject.toml#project.requires-python",
                "fail",
                "Python runtime does not satisfy the project",
                "Observed 3.10.16; pyproject.toml requires >=3.12,<3.14.",
                "Select Python 3.12 or 3.13 with your existing version manager.",
                "Rerun the check, locked dependency install, and project tests.",
                "Keep Python 3.10 until validation succeeds; no automatic rollback exists.",
            ),
            Finding(
                "tool.pnpm",
                "fail",
                "pnpm is missing",
                "package.json declares pnpm@9.15.0, but no pnpm executable was found.",
                "Install the declared pnpm version using your team's chosen workflow.",
                "Check pnpm --version and run the project's locked install and tests.",
                "Preserve the current environment until the replacement is validated.",
            ),
            Finding(
                "lockfiles.multiple",
                "warn",
                "Multiple root lockfile families",
                "Root lockfiles were found for npm and pnpm.",
                "Confirm whether this is an intentional migration before changing any file.",
                "Run the agreed manager's reproducible install and test workflow.",
                "Keep both lockfiles until the team reviews the migration.",
            ),
            Finding("disk.free", "pass", "Project volume free space", "18.4 GiB available."),
        ],
    )
