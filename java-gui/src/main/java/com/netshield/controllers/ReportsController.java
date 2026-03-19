package com.netshield.controllers;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.netshield.models.Report;
import com.netshield.services.ApiClient;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.stage.FileChooser;

import java.io.File;
import java.io.FileWriter;

public class ReportsController {

    @FXML private TableView<Report> reportsTable;
    @FXML private TableColumn<Report, Integer> colId;
    @FXML private TableColumn<Report, String> colTitle;
    @FXML private TableColumn<Report, String> colType;
    @FXML private TableColumn<Report, Integer> colIssues;
    @FXML private TableColumn<Report, String> colDate;

    @FXML private Label statusLabel;
    @FXML private TextArea reportDetail;
    @FXML private Button generateButton;

    private final ApiClient api = new ApiClient();
    private final ObservableList<Report> reports = FXCollections.observableArrayList();

    @FXML
    public void initialize() {
        colId.setCellValueFactory(new PropertyValueFactory<>("reportId"));
        colTitle.setCellValueFactory(new PropertyValueFactory<>("title"));
        colType.setCellValueFactory(new PropertyValueFactory<>("reportType"));
        colIssues.setCellValueFactory(new PropertyValueFactory<>("totalIssues"));
        colDate.setCellValueFactory(new PropertyValueFactory<>("generatedAt"));

        reportsTable.setItems(reports);

        // show details when a row is selected
        reportsTable.getSelectionModel().selectedItemProperty().addListener((obs, old, selected) -> {
            if (selected != null) {
                showReportDetail(selected);
            }
        });

        loadReports();
    }

    @FXML
    private void generateReport() {
        generateButton.setDisable(true);
        statusLabel.setText("Generating report...");

        new Thread(() -> {
            try {
                JsonObject result = api.generateReport("full");

                Platform.runLater(() -> {
                    statusLabel.setText("Report generated");
                    generateButton.setDisable(false);
                    loadReports();
                });
            } catch (Exception e) {
                Platform.runLater(() -> {
                    statusLabel.setText("Error: " + e.getMessage());
                    generateButton.setDisable(false);
                });
            }
        }).start();
    }

    @FXML
    private void refreshReports() {
        loadReports();
    }

    @FXML
    private void exportReport() {
        Report selected = reportsTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            statusLabel.setText("Select a report first");
            return;
        }

        FileChooser chooser = new FileChooser();
        chooser.setTitle("Export Report");
        chooser.setInitialFileName("netshield_report_" + selected.getReportId() + ".txt");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Text Files", "*.txt"));

        File file = chooser.showSaveDialog(reportsTable.getScene().getWindow());
        if (file != null) {
            try (FileWriter writer = new FileWriter(file)) {
                writer.write(buildReportText(selected));
                statusLabel.setText("Exported to " + file.getName());
            } catch (Exception e) {
                statusLabel.setText("Export failed: " + e.getMessage());
            }
        }
    }

    private void loadReports() {
        new Thread(() -> {
            try {
                JsonArray arr = api.getReports();
                Platform.runLater(() -> {
                    reports.clear();
                    for (int i = 0; i < arr.size(); i++) {
                        JsonObject r = arr.get(i).getAsJsonObject();
                        reports.add(new Report(
                            r.get("report_id").getAsInt(),
                            r.get("title").getAsString(),
                            r.get("report_type").getAsString(),
                            r.has("summary") && !r.get("summary").isJsonNull() ? r.get("summary").getAsString() : "",
                            r.get("total_issues").getAsInt(),
                            r.get("critical_count").getAsInt(),
                            r.get("high_count").getAsInt(),
                            r.get("medium_count").getAsInt(),
                            r.get("low_count").getAsInt(),
                            r.get("generated_at").getAsString()
                        ));
                    }
                    statusLabel.setText(reports.size() + " reports loaded");
                });
            } catch (Exception e) {
                Platform.runLater(() -> statusLabel.setText("Could not load reports"));
            }
        }).start();
    }

    private void showReportDetail(Report r) {
        reportDetail.setText(buildReportText(r));
    }

    private String buildReportText(Report r) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== NETSHIELD REPORT ===\n\n");
        sb.append("Title: ").append(r.getTitle()).append("\n");
        sb.append("Type: ").append(r.getReportType()).append("\n");
        sb.append("Generated: ").append(r.getGeneratedAt()).append("\n\n");
        sb.append("--- Summary ---\n");
        sb.append(r.getSummary()).append("\n\n");
        sb.append("--- Issue Breakdown ---\n");
        sb.append("Total Issues: ").append(r.getTotalIssues()).append("\n");
        sb.append("Critical: ").append(r.getCriticalCount()).append("\n");
        sb.append("High: ").append(r.getHighCount()).append("\n");
        sb.append("Medium: ").append(r.getMediumCount()).append("\n");
        sb.append("Low: ").append(r.getLowCount()).append("\n");
        return sb.toString();
    }
}
