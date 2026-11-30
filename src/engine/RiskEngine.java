package engine;

import model.*;
import scanner.AuditScanner;

import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;

public class RiskEngine {
    public List<RiskFinding> evaluatePort(int port, String serviceName) {
        String riskVerdict = switch (port) {
            case 21, 23 -> "Critical risk: Cleartext unencrypted protocol exposed (FTP/Telnet)";
            case 3389, 445 -> "Dangerous administrative remote management port exposed (RDP/SMB)";
            case int p when (p == 3306 || p == 5432 || p == 6379 || p == 27017) ->
                    "Direct database/cache instance exposed: " + serviceName;
            case int p when p < 1024 ->
                    "Privileged system port open: " + p;
            default -> "Standard operational service port: " + port;
        };

        Severity sev = (port == 21 || port == 23 || port == 3389 || port == 445 ||
                port == 3306 || port == 5432 || port == 6379)
                ? Severity.CRITICAL : Severity.INFO;

        return List.of(new RiskFinding(sev, "NETWORK_PORT", riskVerdict));
    }

    public void inspectAssetWithPatternMatching(Asset asset, AuditScanner auditScanner, List<Asset> inventory) {
        if (asset == null || auditScanner == null) return;

        switch (asset) {
            case DomainAsset d when d.getAssetCategory().equals("APEX_DOMAIN") -> {
                System.out.println("  -> [APEX DOMAIN] Auditing Email Governance, TLS, HTTP & Open Ports...");
                auditScanner.checkEmailGovernance(d.getValue())
                        .forEach(f -> d.addFinding(f.severity(), f.category(), "[" + d.getValue() + "] " + f.message()));
                auditDomainTarget(d, d.getValue(), auditScanner);
                if (d.getAssociatedIp() != null && inventory != null) {
                    findAndAuditIpPorts(d.getAssociatedIp(), d.getValue(), d, inventory);
                }
                if (inventory != null) {
                    List<DomainAsset> childSubdomains = inventory.stream()
                            .filter(a -> a instanceof DomainAsset)
                            .map(a -> (DomainAsset) a)
                            .filter(sub -> sub.getValue().endsWith("." + d.getValue()) && !sub.getValue().equalsIgnoreCase(d.getValue()))
                            .toList();

                    for (DomainAsset subAsset : childSubdomains) {
                        auditDomainTarget(subAsset, subAsset.getValue(), auditScanner);
                        if (subAsset.getAssociatedIp() != null) {
                            findAndAuditIpPorts(subAsset.getAssociatedIp(), subAsset.getValue(), subAsset, inventory);
                        }
                    }
                }
            }

            case DomainAsset d -> {
                System.out.println("  -> [SUBDOMAIN] Inspecting TLS, HTTP & Associated IP ports...");
                auditDomainTarget(d, d.getValue(), auditScanner);
                if (d.getAssociatedIp() != null && inventory != null) {
                    findAndAuditIpPorts(d.getAssociatedIp(), d.getValue(), d, inventory);
                }
            }

            case IpAsset ip -> {
                System.out.println("  -> [IP HOST] Evaluating open ports...");
                auditIpAssetDirectly(ip);
            }

            default -> System.out.println("  -> Unrecognized asset category.");
        }

        asset.setLastScanned(Instant.now());
    }


    private void findAndAuditIpPorts(String ipAddress, String domainLabel, DomainAsset domainAsset, List<Asset> inventory) {
        for (Asset a : inventory) {
            if (a instanceof IpAsset ip) {
                if (ip.getValue().equals(ipAddress)) {
                    ip.getOpenPorts().forEach((port, banner) -> {
                        List<RiskFinding> rawFindings = evaluatePort(port, banner);
                        for (RiskFinding raw : rawFindings) {
                            String formattedMessage = String.format("[%s | IP: %s] Port %d open (%s) - %s",
                                    domainLabel, ipAddress, port, banner, raw.message());
                            if (domainAsset.getFindings().stream().noneMatch(f -> f.message().equals(formattedMessage))) {
                                domainAsset.addFinding(raw.severity(), raw.category(), formattedMessage);
                            }
                            if (ip.getFindings().stream().noneMatch(f -> f.message().equals(formattedMessage))) {
                                ip.addFinding(raw.severity(), raw.category(), formattedMessage);
                            }
                        }
                    });
                    break;
                }
            }
        }
    }

    private void auditIpAssetDirectly(IpAsset ipAsset) {
        ipAsset.getOpenPorts().forEach((port, banner) -> {
            List<RiskFinding> rawFindings = evaluatePort(port, banner);
            for (RiskFinding raw : rawFindings) {
                String formattedMessage = String.format("[IP: %s] Port %d open (%s) - %s",
                        ipAsset.getValue(), port, banner, raw.message());

                if (ipAsset.getFindings().stream().noneMatch(f -> f.message().equals(formattedMessage))) {
                    ipAsset.addFinding(raw.severity(), raw.category(), formattedMessage);
                }
            }
        });
    }

    private void auditDomainTarget(Asset asset, String targetDomain, AuditScanner auditScanner) {
        Stream.of(
                auditScanner.checkTls(targetDomain, 443),
                auditScanner.checkHttpAndCors(targetDomain),
                auditScanner.checkNginxHttp2Vulnerability(targetDomain)
        ).flatMap(List::stream).forEach(f -> asset.addFinding(
                f.severity(),
                f.category(),
                String.format("[%s] %s", targetDomain, f.message())
        ));
    }
}
