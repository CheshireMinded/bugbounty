# Pushing to GitHub - Step by Step

## Step 1: Create GitHub Repository

1. Go to https://github.com/new
2. Create a new repository:
   - Repository name: `bugbounty` (or your preferred name)
   - Description: "Bug bounty testing harness with automatic report generation"
   - Choose Public or Private
   - **DO NOT** initialize with README, .gitignore, or license (we already have these)
3. Click "Create repository"

## Step 2: Add All Files and Commit

Run these commands:

```bash
# Add all files (respects .gitignore)
git add .

# Check what will be committed
git status

# Create initial commit
git commit -m "Initial commit: Bug bounty testing harness with automatic report generation"
```

## Step 3: Add GitHub Remote

After creating the repository on GitHub, you'll see a URL like:
- `https://github.com/yourusername/bugbounty.git` (HTTPS)
- `git@github.com:yourusername/bugbounty.git` (SSH)

**For HTTPS (recommended for first time):**
```bash
git remote add origin https://github.com/yourusername/bugbounty.git
```

**For SSH (if you have SSH keys set up):**
```bash
git remote add origin git@github.com:yourusername/bugbounty.git
```

## Step 4: Push to GitHub

```bash
# Push to GitHub (first time)
git push -u origin master

# Or if your default branch is 'main':
git branch -M main
git push -u origin main
```

## Step 5: Verify

Check your GitHub repository - all files should be there!

## Future Updates

After making changes:

```bash
# Add changes
git add .

# Commit with message
git commit -m "Description of changes"

# Push to GitHub
git push
```

## Troubleshooting

### If you get authentication errors:
- Use GitHub Personal Access Token instead of password
- Or set up SSH keys: https://docs.github.com/en/authentication/connecting-to-github-with-ssh

### If branch name is different:
```bash
# Check current branch
git branch

# Rename if needed
git branch -M main  # or master
```

