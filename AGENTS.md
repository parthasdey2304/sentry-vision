# Agent Workflow Instructions

## Post-Change GitHub Workflow (Mandatory)

After implementing and verifying **any** changes in this repository, always follow this exact sequence:

1. **Create a GitHub Issue** describing the changes made (scope, summary, and why they were needed).
2. **Create a Pull Request (PR)** from a short-lived feature branch containing those changes:
   - The PR body **must** explicitly reference and close the issue (e.g., `Closes #<issue-number>` / `Fixes #<issue-number>`).
   - Update/comment on the issue to reference the PR number as well (e.g., `Addressed by PR #<pr-number>`), so both the issue and PR cross-reference each other.
3. **Squash and Merge the PR** into `main` once checks pass.
4. **Delete the newly created PR's source branch** (both remote and local) after squash-merging so that **`main` is the only branch remaining** in the repository.

> **Platform Note (GitHub):** GitHub does not support deleting merged Pull Request records themselves through Git or the GitHub API/UI; only the PR's head/feature branch is deleted after squash-merging so that `main` remains the sole branch in the repo. If deletion of the PR record itself is ever requested, note this limitation rather than pretending it was deleted.

## Quick Command Reference (`gh` CLI)

```powershell
# 1. Create the issue
gh issue create --title "<concise title>" --body "<summary of changes>"

# 2. Push feature branch and create PR linking the issue
git checkout -b <branch-name>
git add -A
git commit -m "<conventional commit message>"
git push -u origin <branch-name>
gh pr create --base main --head <branch-name> --title "<title>" --body "Closes #<issue-number>"

# Cross-reference the PR on the issue
gh issue comment <issue-number> --body "Addressed by PR #<pr-number>."

# 3. Squash and merge the PR, and delete the remote & local branch
gh pr merge <pr-number> --squash --delete-branch
git checkout main
git pull origin main
git branch -D <branch-name> 2>$null
```
