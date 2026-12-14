import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const root = path.resolve(import.meta.dirname, "..");

test("Linux runtime binaries match the application dependencies in the image SBOM", (context) => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "scripts/release-go-targets.json"), "utf8"));
  const image = manifest.distributions["runtime-image"];
  const platforms = manifest.platforms[image.platforms];
  assert.ok(platforms.length > 0 && image.targets.length > 0);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "flowersec-runtime-"));
  context.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const binary = path.join(directory, "flowersec-runtime");
  const linked = new Set();
  for (const { goos, goarch } of platforms) {
    for (const target of image.targets) {
      execFileSync("go", ["-C", target.module, "build", "-mod=readonly", "-trimpath", "-ldflags=-s -w", "-o", binary, target.package], {
        cwd: root,
        env: { ...process.env, GOWORK: "off", CGO_ENABLED: "0", GOOS: goos, GOARCH: goarch },
      });
      const metadata = JSON.parse(execFileSync("go", ["version", "-m", "-json", binary], { encoding: "utf8" }));
      for (const dependency of metadata.Deps) {
        const selected = dependency.Replace ?? dependency;
        linked.add(`${selected.Path}@${selected.Version}`);
      }
    }
  }
  const sbom = JSON.parse(fs.readFileSync(path.join(root, "release-compliance/runtime-image/sbom/cyclonedx.json"), "utf8"));
  const expected = sbom.components.filter(component => component.purl.startsWith("pkg:golang/"));
  assert.deepEqual([...linked].sort(), expected.map(component => `${component.name}@${component.version}`).sort());
});
