package com.netshield.controllers;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.netshield.models.ScanResult;
import com.netshield.services.ApiClient;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.scene.control.cell.PropertyValueFactory;

public class ScanController {

    @FXML private TextField targetField;
    @FXML private TextField portStartField;
    @FXML private TextField portEndField;
    @FXML private Button scanButton;
    @FXML private Label statusLabel;
    @FXML private Label scanInfoLabel;
    @FXML private ProgressBar progressBar;

    @FXML private TableView<ScanResult> resultsTable;
    @FXML private TableColumn<ScanResult, Integer> colPort;
    @FXML private TableColumn<ScanResult, String> colProtocol;
    @FXML private TableColumn<ScanResult, String> colService;
    @FXML private TableColumn<ScanResult, String> colVersion;
    @FXML private TableColumn<ScanResult, String> colRisk;

    private final ApiClient api = new ApiClient();
    private final ObservableList<ScanResult> results = FXCollections.observableArrayList();

    @FXML
    public void initialize() {
        colPort.setCellValueFactory(new PropertyValueFactory<>("port"));
        colProtocol.setCellValueFactory(new PropertyValueFactory<>("protocol"));
        colService.setCellValueFactory(new PropertyValueFactory<>("service"));
        colVersion.setCellValueFactory(new PropertyValueFactory<>("version"));
        colRisk.setCellValueFactory(new PropertyValueFactory<>("riskLevel"));

        // color code the risk column
        colRisk.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String risk, boolean empty) {
                super.updateItem(risk, empty);
                if (empty || risk == null) {
                    setText(null);
                    setStyle("");
                } else {
                    setText(risk.toUpperCase());
                    switch (risk.toLowerCase()) {
                        case "critical" -> setStyle("-fx-text-fill: #ff1744; -fx-font-weight: bold;");
                        case "high" -> setStyle("-fx-text-fill: #ff5722; -fx-font-weight: bold;");
                        case "medium" -> setStyle("-fx-text-fill: #ff9800;");
                        case "low" -> setStyle("-fx-text-fill: #4caf50;");
                        default -> setStyle("-fx-text-fill: #90a4ae;");
                    }
                }
            }
        });

        resultsTable.setItems(results);
        resultsTable.setPlaceholder(new Label("No scan results yet. Enter a target and click Scan."));
    }

    @FXML
    private void startScan() {
        String target = targetField.getText().trim();
        if (target.isEmpty()) {
            statusLabel.setText("Please enter a target IP or hostname");
            return;
        }

        int portStart, portEnd;
        try {
            portStart = Integer.parseInt(portStartField.getText().trim());
            portEnd = Integer.parseInt(portEndField.getText().trim());
        } catch (NumberFormatException e) {
            statusLabel.setText("Invalid port range");
            return;
        }

        if (portStart < 1 || portEnd > 65535 || portStart > portEnd) {
            statusLabel.setText("Port range must be 1-65535");
            return;
        }

        // disable button, show progress
        scanButton.setDisable(true);
        progressBar.setVisible(true);
        progressBar.setProgress(-1);  // indeterminate
        results.clear();
        statusLabel.setText("Scanning " + target + "...");
        scanInfoLabel.setText("Ports " + portStart + "-" + portEnd);

        new Thread(() -> {
            try {
                JsonObject resp = api.startScan(target, portStart, portEnd, "full_scan");
                int scanId = resp.get("scan_id").getAsInt();

                // poll for completion
                boolean done = false;
                while (!done) {
                    Thread.sleep(2000);
                    JsonObject scan = api.getScan(scanId);
                    String status = scan.get("status").getAsString();

                    if (status.equals("completed") || status.equals("failed")) {
                        done = true;
                        JsonArray openPorts = scan.getAsJsonArray("results");
                        JsonArray vulns = scan.getAsJsonArray("vulnerabilities");

                        Platform.runLater(() -> {
                            if (status.equals("completed")) {
                                results.clear();
                                for (int i = 0; i < openPorts.size(); i++) {
                                    JsonObject p = openPorts.get(i).getAsJsonObject();
                                    results.add(new ScanResult(
                                        p.get("port").getAsInt(),
                                        getStr(p, "protocol"),
                                        getStr(p, "service"),
                                        getStr(p, "version"),
                                        getStr(p, "risk_level"),
                                        getStr(p, "banner")
                                    ));
                                }
                                statusLabel.setText("Scan complete - " + openPorts.size() + " open ports, " + vulns.size() + " vulnerabilities");
                            } else {
                                statusLabel.setText("Scan failed");
                            }
                            scanButton.setDisable(false);
                            progressBar.setVisible(false);
                        });
                    }
                }

            } catch (Exception e) {
                Platform.runLater(() -> {
                    statusLabel.setText("Error: " + e.getMessage());
                    scanButton.setDisable(false);
                    progressBar.setVisible(false);
                });
            }
        }).start();
    }

    private String getStr(JsonObject obj, String key) {
        if (obj.has(key) && !obj.get(key).isJsonNull()) {
            return obj.get(key).getAsString();
        }
        return null;
    }
}
