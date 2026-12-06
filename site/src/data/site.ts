import releaseManifest from "../../../.release-please-manifest.json";

export const siteMetadata = {
  name: "repyy",
  origin: "https://repyy.dev",
  repository: "https://github.com/Kevin-Umali/repyy",
  themeColor: "#f5f5f7",
} as const;

export const release = {
  version: `v${releaseManifest["."]}`,
  notes: "/changelog/",
} as const;
