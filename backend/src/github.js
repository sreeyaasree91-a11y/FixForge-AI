const GITHUB_API = "https://api.github.com";

async function githubRequest(path, token, options = {}) {
  const response = await fetch(`${GITHUB_API}${path}`, {
    ...options,
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "User-Agent": "FixForge-AI",
      ...(options.headers || {})
    }
  });

  if (!response.ok) {
    const message = await response.text();
    throw new Error(`GitHub API error (${response.status}): ${message}`);
  }

  if (response.status === 204) {
    return null;
  }

  return response.json();
}

async function getAuthenticatedUser(token) {
  return githubRequest("/user", token);
}

async function getDefaultBranch(owner, repo, token) {
  const repoData = await githubRequest(`/repos/${owner}/${repo}`, token);
  return repoData.default_branch;
}

async function getRepoTree(owner, repo, branch, token) {
  const refData = await githubRequest(`/repos/${owner}/${repo}/git/ref/heads/${branch}`, token);
  const commitData = await githubRequest(`/repos/${owner}/${repo}/git/commits/${refData.object.sha}`, token);
  const treeRef = await githubRequest(`/repos/${owner}/${repo}/git/trees/${commitData.tree.sha}?recursive=1`, token);
  return treeRef.tree || [];
}

async function getFile(owner, repo, filePath, token, ref) {
  const encodedPath = encodeURIComponent(filePath).replace(/%2F/g, "/");
  return githubRequest(`/repos/${owner}/${repo}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`, token);
}

async function ensureBranch(owner, repo, baseBranch, branchName, token) {
  try {
    await githubRequest(`/repos/${owner}/${repo}/git/ref/heads/${branchName}`, token);
    return branchName;
  } catch (_error) {
    const baseRef = await githubRequest(`/repos/${owner}/${repo}/git/ref/heads/${baseBranch}`, token);
    await githubRequest(`/repos/${owner}/${repo}/git/refs`, token, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ref: `refs/heads/${branchName}`,
        sha: baseRef.object.sha
      })
    });
    return branchName;
  }
}

async function updateFile(owner, repo, filePath, branch, content, sha, token, message) {
  const encodedPath = encodeURIComponent(filePath).replace(/%2F/g, "/");
  return githubRequest(`/repos/${owner}/${repo}/contents/${encodedPath}`, token, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      message,
      branch,
      sha,
      content: Buffer.from(content, "utf8").toString("base64")
    })
  });
}

async function createPullRequest(owner, repo, base, head, token) {
  return githubRequest(`/repos/${owner}/${repo}/pulls`, token, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      title: "Automated Security Fix by FixForge AI",
      body: "Fixes vulnerabilities detected in dependencies.",
      head,
      base
    })
  });
}

module.exports = {
  createPullRequest,
  ensureBranch,
  getAuthenticatedUser,
  getDefaultBranch,
  getFile,
  getRepoTree,
  updateFile
};
