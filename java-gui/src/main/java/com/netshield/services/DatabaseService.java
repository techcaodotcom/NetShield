package com.netshield.services;

import com.netshield.models.Report;
import com.netshield.models.ScanResult;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class DatabaseService {

    private static final String URL = "jdbc:mysql://localhost:3306/netshield";
    private static final String USER = "root";
    private static final String PASS = "";

    private Connection getConnection() throws SQLException {
        return DriverManager.getConnection(URL, USER, PASS);
    }

    // test if we can connect
    public boolean testConnection() {
        try (Connection conn = getConnection()) {
            return conn != null && !conn.isClosed();
        } catch (SQLException e) {
            return false;
        }
    }

    // get scan results for a specific scan
    public List<ScanResult> getScanResults(int scanId) {
        List<ScanResult> results = new ArrayList<>();
        String sql = "SELECT * FROM scan_results WHERE scan_id = ? ORDER BY port";

        try (Connection conn = getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setInt(1, scanId);
            ResultSet rs = stmt.executeQuery();

            while (rs.next()) {
                results.add(new ScanResult(
                    rs.getInt("port"),
                    rs.getString("protocol"),
                    rs.getString("service"),
                    rs.getString("version"),
                    rs.getString("risk_level"),
                    rs.getString("banner")
                ));
            }
        } catch (SQLException e) {
            System.err.println("Error fetching scan results: " + e.getMessage());
        }

        return results;
    }

    // get all reports
    public List<Report> getAllReports() {
        List<Report> reports = new ArrayList<>();
        String sql = "SELECT * FROM reports ORDER BY generated_at DESC";

        try (Connection conn = getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {

            while (rs.next()) {
                reports.add(new Report(
                    rs.getInt("report_id"),
                    rs.getString("title"),
                    rs.getString("report_type"),
                    rs.getString("summary"),
                    rs.getInt("total_issues"),
                    rs.getInt("critical_count"),
                    rs.getInt("high_count"),
                    rs.getInt("medium_count"),
                    rs.getInt("low_count"),
                    rs.getString("generated_at")
                ));
            }
        } catch (SQLException e) {
            System.err.println("Error fetching reports: " + e.getMessage());
        }

        return reports;
    }

    // get total scan count
    public int getTotalScans() {
        return getCount("SELECT COUNT(*) FROM scans");
    }

    // get total vulnerability count
    public int getTotalVulnerabilities() {
        return getCount("SELECT COUNT(*) FROM vulnerabilities");
    }

    private int getCount(String sql) {
        try (Connection conn = getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            if (rs.next()) return rs.getInt(1);
        } catch (SQLException e) {
            System.err.println("Count query failed: " + e.getMessage());
        }
        return 0;
    }
}
