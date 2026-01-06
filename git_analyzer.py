"""
Git Analyzer Module
===================
Analyzes git history for security-relevant changes, fixes, and patterns.
"""

import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from datetime import datetime


class GitAnalyzer:
    """Analyzes git repository for security-relevant information."""

    # Patterns to identify security-relevant commits
    SECURITY_PATTERNS = [
        r"fix:?\s*(security|vuln|exploit|attack|overflow|underflow|reentran)",
        r"(patch|hotfix|critical|urgent|emergency)",
        r"(CVE-|finding\s*\d+|audit)",
        r"(auth|access.control|permission|privilege)",
        r"(reentrancy|overflow|underflow|injection|manipulation)",
        r"(bounds|validation|check|verify|require)",
    ]

    def __init__(self, repo_path: str):
        self.repo_path = Path(repo_path)
        self._verify_git_repo()

    def _verify_git_repo(self):
        """Verify the path is a git repository."""
        git_dir = self.repo_path / ".git"
        if not git_dir.exists():
            # Check if it's inside a git repo
            result = self._run_git(["rev-parse", "--git-dir"])
            if not result:
                raise ValueError(f"Not a git repository: {self.repo_path}")

    def _run_git(self, args: List[str], capture_output: bool = True) -> Optional[str]:
        """Run a git command and return output."""
        try:
            result = subprocess.run(
                ["git"] + args,
                cwd=self.repo_path,
                capture_output=capture_output,
                text=True,
                timeout=60
            )
            if result.returncode == 0:
                return result.stdout.strip()
            return None
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return None

    def analyze(self, since_commit: str = None, since_date: str = None) -> Dict:
        """Perform full git analysis."""
        results = {
            "current_commit": self.get_current_commit(),
            "current_branch": self.get_current_branch(),
            "remote_status": self.get_remote_status(),
            "commit_count": 0,
            "files_changed": 0,
            "security_commits": [],
            "recent_changes": [],
            "hotspot_files": []
        }

        # Get commit history
        commits = self.get_commits(since_commit=since_commit, since_date=since_date)
        results["commit_count"] = len(commits)

        # Analyze for security patterns
        results["security_commits"] = self.find_security_commits(commits)

        # Get hotspot files (most changed)
        results["hotspot_files"] = self.get_hotspot_files(since_commit=since_commit)

        # Get recent changes to Solidity files
        results["recent_changes"] = self.get_recent_sol_changes(limit=20)

        return results

    def get_current_commit(self) -> Optional[str]:
        """Get current HEAD commit hash."""
        return self._run_git(["rev-parse", "HEAD"])

    def get_current_branch(self) -> Optional[str]:
        """Get current branch name."""
        return self._run_git(["rev-parse", "--abbrev-ref", "HEAD"])

    def get_remote_status(self) -> Dict:
        """Check if local is ahead/behind remote."""
        status = {
            "ahead": 0,
            "behind": 0,
            "remote": None
        }

        # Fetch latest (silently)
        self._run_git(["fetch", "--quiet"])

        # Get remote
        remote = self._run_git(["remote"])
        if remote:
            status["remote"] = remote.split('\n')[0]

            # Get ahead/behind count
            result = self._run_git([
                "rev-list", "--left-right", "--count",
                f"HEAD...{status['remote']}/main"
            ])
            if result:
                parts = result.split()
                if len(parts) == 2:
                    status["ahead"] = int(parts[0])
                    status["behind"] = int(parts[1])

        return status

    def get_commits(self, since_commit: str = None, since_date: str = None,
                   limit: int = 500) -> List[Dict]:
        """Get commit history."""
        args = ["log", f"--max-count={limit}", "--format=%H|%ad|%s", "--date=short"]

        if since_commit:
            args.append(f"{since_commit}..HEAD")
        elif since_date:
            args.append(f"--since={since_date}")

        result = self._run_git(args)
        if not result:
            return []

        commits = []
        for line in result.split('\n'):
            if '|' in line:
                parts = line.split('|', 2)
                if len(parts) == 3:
                    commits.append({
                        "hash": parts[0],
                        "date": parts[1],
                        "message": parts[2]
                    })

        return commits

    def find_security_commits(self, commits: List[Dict]) -> List[Dict]:
        """Find commits that match security patterns."""
        security_commits = []

        combined_pattern = '|'.join(self.SECURITY_PATTERNS)
        regex = re.compile(combined_pattern, re.IGNORECASE)

        for commit in commits:
            if regex.search(commit["message"]):
                security_commits.append(commit)

        return security_commits

    def get_hotspot_files(self, since_commit: str = None, limit: int = 20) -> List[Dict]:
        """Get files with most changes (hotspots)."""
        args = ["log", "--name-only", "--format=", "--diff-filter=AMCR"]

        if since_commit:
            args.append(f"{since_commit}..HEAD")

        result = self._run_git(args)
        if not result:
            return []

        # Count file occurrences
        file_counts = {}
        for line in result.split('\n'):
            line = line.strip()
            if line and line.endswith('.sol'):
                file_counts[line] = file_counts.get(line, 0) + 1

        # Sort by count
        sorted_files = sorted(file_counts.items(), key=lambda x: x[1], reverse=True)

        return [{"file": f, "changes": c} for f, c in sorted_files[:limit]]

    def get_recent_sol_changes(self, limit: int = 20) -> List[Dict]:
        """Get recent changes to Solidity files."""
        args = ["log", f"--max-count={limit}", "--format=%H|%ad|%s",
                "--date=short", "--", "*.sol"]

        result = self._run_git(args)
        if not result:
            return []

        changes = []
        for line in result.split('\n'):
            if '|' in line:
                parts = line.split('|', 2)
                if len(parts) == 3:
                    changes.append({
                        "hash": parts[0][:8],
                        "date": parts[1],
                        "message": parts[2]
                    })

        return changes

    def get_file_history(self, file_path: str, since_date: str = None) -> List[Dict]:
        """Get commit history for a specific file."""
        args = ["log", "--format=%H|%ad|%an|%s", "--date=short", "--follow"]

        if since_date:
            args.append(f"--since={since_date}")

        args.append("--")
        args.append(file_path)

        result = self._run_git(args)
        if not result:
            return []

        history = []
        for line in result.split('\n'):
            if '|' in line:
                parts = line.split('|', 3)
                if len(parts) == 4:
                    history.append({
                        "hash": parts[0],
                        "date": parts[1],
                        "author": parts[2],
                        "message": parts[3]
                    })

        return history

    def search_commits(self, keyword: str) -> List[Dict]:
        """Search commits by keyword in message."""
        result = self._run_git([
            "log", "--all", "--oneline", f"--grep={keyword}", "-i"
        ])

        if not result:
            return []

        commits = []
        for line in result.split('\n'):
            if line.strip():
                parts = line.split(' ', 1)
                commits.append({
                    "hash": parts[0],
                    "message": parts[1] if len(parts) > 1 else ""
                })

        return commits

    def get_diff(self, commit: str = None, file_path: str = None) -> str:
        """Get diff for a commit or file."""
        args = ["diff"]

        if commit:
            args.append(commit)

        if file_path:
            args.append("--")
            args.append(file_path)

        return self._run_git(args) or ""

    def check_for_pattern_in_file(self, file_path: str, pattern: str,
                                  since_commit: str = None) -> List[Dict]:
        """Check if a pattern was added/removed in file history."""
        args = [
            "log", "-p", f"-S{pattern}",
            "--format=%H|%ad|%s", "--date=short"
        ]

        if since_commit:
            args.append(f"{since_commit}..HEAD")

        args.append("--")
        args.append(file_path)

        result = self._run_git(args)
        if not result:
            return []

        matches = []
        current_commit = None

        for line in result.split('\n'):
            if '|' in line and len(line.split('|')) == 3:
                parts = line.split('|')
                current_commit = {
                    "hash": parts[0],
                    "date": parts[1],
                    "message": parts[2],
                    "changes": []
                }
                matches.append(current_commit)
            elif current_commit and (line.startswith('+') or line.startswith('-')):
                if pattern.lower() in line.lower():
                    current_commit["changes"].append(line)

        return matches

    def compare_commits(self, commit1: str, commit2: str,
                       file_pattern: str = "*.sol") -> Dict:
        """Compare two commits."""
        result = self._run_git([
            "diff", "--stat", commit1, commit2, "--", file_pattern
        ])

        files_changed = []
        if result:
            for line in result.split('\n')[:-1]:  # Skip summary line
                if '|' in line:
                    file_name = line.split('|')[0].strip()
                    files_changed.append(file_name)

        return {
            "commit1": commit1,
            "commit2": commit2,
            "files_changed": files_changed,
            "count": len(files_changed)
        }
