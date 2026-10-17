"use strict";
const axios = require("axios");
const { sonarBaseUrl, sonarProjectKey, sonarAuthAxiosConfig } = require("../routes/sast/config");

async function ensureSonarProject(project, client = axios) {
  const host = sonarBaseUrl();
  const hostname = new URL(host).hostname;
  if (hostname !== "sonarcloud.io" && hostname !== "sonarqube.us") return;
  const key = sonarProjectKey(project.id);
  const organization = process.env.SONAR_ORGANIZATION?.trim();
  if (!organization) throw new Error("Set SONAR_ORGANIZATION to your SonarCloud organization key.");
  const lookup = async () => {
    try {
      const { data } = await client.get(`${host}/api/components/show`, sonarAuthAxiosConfig({ params: { component: key } }));
      if (data.component?.organization !== organization) {
        throw new Error("SonarCloud project belongs to a different organization.");
      }
      const privateRepo = project.is_private === true || String(project.is_private).toLowerCase() === "true";
      if (privateRepo && data.component?.visibility !== "private") {
        throw new Error("Private repository cannot be analyzed in a public SonarCloud project.");
      }
      return true;
    } catch (error) {
      if (error.response?.status === 404) return false;
      throw error;
    }
  };
  try {
    if (await lookup()) return key;
    // Unknown repository privacy defaults to private; never publish private code.
    const publicRepo = project.is_private === false || project.is_private === "false";
    const body = new URLSearchParams({
      organization, project: key, name: project.name || key,
      visibility: publicRepo ? "public" : "private",
    });
    try {
      await client.post(`${host}/api/projects/create`, body.toString(), sonarAuthAxiosConfig({
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
      }));
    } catch (error) {
      // Another request may have created the project concurrently.
      if (error.response?.status !== 400 || !(await lookup())) throw error;
    }
    return key;
  } catch (error) {
    const status = error.response?.status;
    if (status === 401 || status === 403) {
      throw new Error(`SonarCloud project setup denied (HTTP ${status}). Check SONAR_TOKEN and organization Create Projects/Execute Analysis permissions.`);
    }
    if (status) throw new Error(`SonarCloud project setup failed (HTTP ${status}). Check organization permissions and plan support for the repository visibility.`);
    throw error;
  }
}
module.exports = { ensureSonarProject };
