import changelog from "../../CHANGELOG.md?raw";

const latestVersion = changelog.match(/^## \[(\d+\.\d+\.\d+)\]/m)?.[1];
if (!latestVersion) throw new Error("Expected a release heading like ## [1.2.3] in site/CHANGELOG.md");

export const siteMetadata = {
  name: "repyy",
  origin: "https://repyy.dev",
  repository: "https://github.com/Kevin-Umali/repyy",
  themeColor: "#f5f5f7",
} as const;

export const release = {
  version: `v${latestVersion}`,
  notes: "/changelog/",
} as const;
