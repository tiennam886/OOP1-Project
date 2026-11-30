package core;

import model.*;

import java.util.*;
import java.util.function.Predicate;

public class AssetFilters {
    public static Predicate<Asset> byEnvironment(Environment... envs) {
        return asset -> Arrays.stream(envs)
                .anyMatch(env -> asset.getEnvironment() == env);
    }

    public static Predicate<Asset> isPublicExposed() {
        return asset -> asset.getExposure() == Exposure.PUBLIC;
    }

    public static Predicate<Asset> riskScoreAbove(int threshold) {
        return asset -> asset.calculateRiskScore() > threshold;
    }

    public static List<Asset> filterByApexDomainCluster(List<Asset> inventory, String apexDomainInput) {
        if (inventory == null || apexDomainInput == null || apexDomainInput.isBlank()) {
            return Collections.emptyList();
        }

        String cleanApex = apexDomainInput.trim().toLowerCase();

        List<DomainAsset> clusterDomains = inventory.stream()
                .filter(a -> a instanceof DomainAsset)
                .map(a -> (DomainAsset) a)
                .filter(d -> d.getValue().equalsIgnoreCase(cleanApex) || d.getValue().endsWith("." + cleanApex))
                .toList();

        Set<String> clusterIps = new HashSet<>();
        for (DomainAsset d : clusterDomains) {
            if (d.getAssociatedIp() != null && !d.getAssociatedIp().isBlank()) {
                clusterIps.add(d.getAssociatedIp());
            }
        }

        return inventory.stream()
                .filter(a -> {
                    if (a instanceof DomainAsset d) {
                        return d.getValue().equalsIgnoreCase(cleanApex) || d.getValue().endsWith("." + cleanApex);
                    } else if (a instanceof IpAsset ip) {
                        return clusterIps.contains(ip.getValue());
                    }
                    return false;
                })
                .toList();
    }

    public static List<Asset> filterByOwner(List<Asset> inventory, String ownerQuery) {
        if (inventory == null || ownerQuery == null || ownerQuery.isBlank()) {
            return Collections.emptyList();
        }

        String cleanQuery = ownerQuery.trim().toLowerCase();

        List<Asset> directMatches = inventory.stream()
                .filter(a -> a.getOwner() != null &&
                        (a.getOwner().getTeamName().toLowerCase().contains(cleanQuery) ||
                                a.getOwner().getEmail().toLowerCase().contains(cleanQuery)))
                .toList();

        Set<Asset> resultSet = new LinkedHashSet<>(directMatches);

        for (Asset a : directMatches) {
            if (a instanceof DomainAsset d) {
                String domainVal = d.getValue();
                inventory.stream()
                        .filter(x -> x instanceof DomainAsset)
                        .map(x -> (DomainAsset) x)
                        .filter(apex -> "APEX_DOMAIN".equalsIgnoreCase(apex.getAssetCategory()) &&
                                (domainVal.equalsIgnoreCase(apex.getValue()) || domainVal.endsWith("." + apex.getValue())))
                        .forEach(resultSet::add);
            } else if (a instanceof IpAsset ip) {
                inventory.stream()
                        .filter(x -> x instanceof DomainAsset)
                        .map(x -> (DomainAsset) x)
                        .filter(d -> ip.getValue().equalsIgnoreCase(d.getAssociatedIp()))
                        .forEach(resultSet::add);
            }
        }

        return new ArrayList<>(resultSet);
    }
}
