package com.netshield.controllers;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.netshield.services.ApiClient;
import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.layout.VBox;

public class DashboardController {

    @FXML private Label totalScansLabel;
    @FXML private Label openPortsLabel;
    @FXML private Label vulnsLabel;
    @FXML private Label reportsLabel;
    @FXML private Label criticalLabel;
    @FXML private Label highLabel;
    @FXML private Label mediumLabel;
    @FXML private Label lowLabel;
    @FXML private VBox recentActivity;
    @FXML private Label statusLabel;

    private final ApiClient api = new ApiClient();

    @FXML
    public void initialize() {
        loadStats();
    }

    @FXML
    private void refreshDashboard() {
        loadStats();
    }

    private void loadStats() {
        statusLabel.setText("Loading...");

        new Thread(() -> {
            try {
                JsonObject stats = api.getDashboardStats();

                Platform.runLater(() -> {
                    totalScansLabel.setText(String.valueOf(stats.get("total_scans").getAsInt()));
                    openPortsLabel.setText(String.valueOf(stats.get("total_open_ports").getAsInt()));
                    vulnsLabel.setText(String.valueOf(stats.get("total_vulnerabilities").getAsInt()));
                    reportsLabel.setText(String.valueOf(stats.get("total_reports").getAsInt()));

                    JsonObject sev = stats.getAsJsonObject("severity_counts");
                    criticalLabel.setText(String.valueOf(sev.get("critical").getAsInt()));
                    highLabel.setText(String.valueOf(sev.get("high").getAsInt()));
                    mediumLabel.setText(String.valueOf(sev.get("medium").getAsInt()));
                    lowLabel.setText(String.valueOf(sev.get("low").getAsInt()));

                    // recent scans
                    recentActivity.getChildren().clear();
                    JsonArray recent = stats.getAsJsonArray("recent_scans");
                    for (int i = 0; i < recent.size(); i++) {
                        JsonObject scan = recent.get(i).getAsJsonObject();
                        String target = scan.get("target").getAsString();
                        String status = scan.get("status").getAsString();
                        int openPorts = scan.get("open_ports_found").getAsInt();
                        String date = scan.get("created_at").getAsString();

                        Label item = new Label(String.format("%s  |  %s  |  %d open ports  |  %s",
                                target, status, openPorts, date));
                        item.getStyleClass().add("activity-item");
                        recentActivity.getChildren().add(item);
                    }

                    statusLabel.setText("Engine connected");
                    statusLabel.getStyleClass().removeAll("status-error");
                    statusLabel.getStyleClass().add("status-ok");
                });

            } catch (Exception e) {
                Platform.runLater(() -> {
                    statusLabel.setText("Engine offline - start Python server");
                    statusLabel.getStyleClass().removeAll("status-ok");
                    statusLabel.getStyleClass().add("status-error");
                    totalScansLabel.setText("--");
                    openPortsLabel.setText("--");
                    vulnsLabel.setText("--");
                    reportsLabel.setText("--");
                });
            }
        }).start();
    }
}
