package supplychain_test

import (
	"strings"
	"testing"

	"github.com/Kevin-Umali/repyy/internal/model"
)

func TestScanJVMWrapperFlagsRedirectedDistributionAndMissingChecksum(t *testing.T) {
	t.Parallel()
	findings := scanInertPackageFixture(t, "gradle/wrapper/gradle-wrapper.properties", "distributionUrl=https\\://mirror.invalid/gradle-9.1-bin.zip\n")
	for _, id := range []string{"JVMWRAP-001", "JVMWRAP-002"} {
		if !hasRule(findings, id) {
			t.Fatalf("missing %s: %+v", id, findings)
		}
	}
	if finding, ok := ruleFinding(findings, "JVMWRAP-001"); !ok || finding.Severity != model.SeverityHigh || finding.Disposition != model.DispositionReview {
		t.Fatalf("unexpected source finding: %+v", finding)
	}
	if finding, ok := ruleFinding(findings, "JVMWRAP-002"); !ok || finding.Severity != model.SeverityMedium || finding.Disposition != model.DispositionHarden {
		t.Fatalf("unexpected missing checksum finding: %+v", finding)
	}
	unexpectedPort := scanInertPackageFixture(t, "gradle/wrapper/gradle-wrapper.properties", "distributionUrl=https\\://services.gradle.org:444/distributions/gradle-9.1-bin.zip\ndistributionSha256Sum="+strings.Repeat("a", 64)+"\n")
	if !hasRule(unexpectedPort, "JVMWRAP-001") || hasRule(unexpectedPort, "JVMWRAP-002") {
		t.Fatalf("official host on unexpected port was trusted or checksum ignored: %+v", unexpectedPort)
	}
}

func TestScanJVMWrapperFlagsMalformedChecksum(t *testing.T) {
	t.Parallel()
	findings := scanInertPackageFixture(t, ".mvn/wrapper/maven-wrapper.properties", "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.11/apache-maven-3.9.11-bin.zip\ndistributionSha256Sum=not-a-sha\n")
	if !hasRule(findings, "JVMWRAP-003") || hasRule(findings, "JVMWRAP-002") {
		t.Fatalf("malformed checksum was classified incorrectly: %+v", findings)
	}
	finding, _ := ruleFinding(findings, "JVMWRAP-003")
	if finding.Severity != model.SeverityHigh || finding.Disposition != model.DispositionReview {
		t.Fatalf("unexpected malformed checksum finding: %+v", finding)
	}
}

func TestScanJVMWrapperAcceptsOfficialPinnedGradleAndMavenDistributions(t *testing.T) {
	t.Parallel()
	checksum := strings.Repeat("a", 64)
	for path, body := range map[string]string{
		"lib/gradle/wrapper/gradle-wrapper.properties": "distributionUrl https\\://services.gradle.org/distributions/gradle-9.1-bin.zip\ndistributionSha256Sum\t" + checksum + "\n",
		"app/gradle/wrapper/gradle-wrapper.properties": "# comment\\\ndistributionUrl=https\\://services.gradle.org/\\\n  distributions/\\\n\tgradle.zip\ndistributionSha256Sum=" + checksum[:32] + "\\\n  " + checksum[32:] + "\n",
		"gradle/wrapper/gradle-wrapper.properties":     "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.1-bin.zip\ndistributionSha256Sum=" + checksum + "\n",
		".mvn/wrapper/maven-wrapper.properties":        "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.11/apache-maven-3.9.11-bin.zip\ndistributionSha256Sum=" + checksum + "\n",
	} {
		for _, eol := range []string{"\n", "\r\n", "\r"} {
			findings := scanInertPackageFixture(t, path, strings.ReplaceAll(body, "\n", eol))
			if len(findings) != 0 {
				t.Fatalf("benign wrapper %s with %q endings produced findings: %+v", path, eol, findings)
			}
		}
	}
}
