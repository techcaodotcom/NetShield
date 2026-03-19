package com.netshield.controllers;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.netshield.services.ApiClient;
import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.stage.DirectoryChooser;

import java.io.File;

public class PasswordController {

    // strength tab
    @FXML private PasswordField strengthPasswordField;
    @FXML private ProgressBar strengthBar;
    @FXML private Label strengthScoreLabel;
    @FXML private Label strengthRatingLabel;
    @FXML private Label strengthFeedbackLabel;
    @FXML private Label entropyLabel;
    @FXML private Label checkUpperLabel;
    @FXML private Label checkLowerLabel;
    @FXML private Label checkDigitLabel;
    @FXML private Label checkSpecialLabel;

    // breach tab
    @FXML private PasswordField breachPasswordField;
    @FXML private Label breachResultLabel;
    @FXML private Label breachCountLabel;
    @FXML private Button breachCheckButton;

    // code scan tab
    @FXML private TextField directoryField;
    @FXML private Label codeScanStatusLabel;
    @FXML private TextArea codeScanResults;
    @FXML private Button codeScanButton;

    private final ApiClient api = new ApiClient();

    @FXML
    public void initialize() {
        strengthBar.setProgress(0);
    }

    @FXML
    private void checkStrength() {
        String password = strengthPasswordField.getText();
        if (password.isEmpty()) {
            strengthRatingLabel.setText("Enter a password");
            return;
        }

        new Thread(() -> {
            try {
                JsonObject result = api.checkPassword(password);

                Platform.runLater(() -> {
                    int score = result.get("score").getAsInt();
                    String rating = result.get("rating").getAsString();
                    double entropy = result.get("entropy").getAsDouble();

                    strengthBar.setProgress(score / 100.0);
                    strengthScoreLabel.setText(score + "/100");
                    strengthRatingLabel.setText(rating);
                    entropyLabel.setText(String.format("%.1f bits", entropy));

                    // color the bar based on score
                    String barColor;
                    if (score >= 80) barColor = "#4caf50";
                    else if (score >= 60) barColor = "#8bc34a";
                    else if (score >= 40) barColor = "#ff9800";
                    else if (score >= 20) barColor = "#ff5722";
                    else barColor = "#f44336";
                    strengthBar.setStyle("-fx-accent: " + barColor + ";");

                    // checkmarks
                    checkUpperLabel.setText(result.get("has_uppercase").getAsBoolean() ? "Yes" : "No");
                    checkLowerLabel.setText(result.get("has_lowercase").getAsBoolean() ? "Yes" : "No");
                    checkDigitLabel.setText(result.get("has_digits").getAsBoolean() ? "Yes" : "No");
                    checkSpecialLabel.setText(result.get("has_special").getAsBoolean() ? "Yes" : "No");

                    // feedback
                    JsonArray fb = result.getAsJsonArray("feedback");
                    StringBuilder fbText = new StringBuilder();
                    for (int i = 0; i < fb.size(); i++) {
                        fbText.append("- ").append(fb.get(i).getAsString()).append("\n");
                    }
                    strengthFeedbackLabel.setText(fbText.toString());
                });

            } catch (Exception e) {
                Platform.runLater(() -> strengthRatingLabel.setText("Error: engine offline"));
            }
        }).start();
    }

    @FXML
    private void checkBreach() {
        String password = breachPasswordField.getText();
        if (password.isEmpty()) {
            breachResultLabel.setText("Enter a password to check");
            return;
        }

        breachCheckButton.setDisable(true);
        breachResultLabel.setText("Checking...");

        new Thread(() -> {
            try {
                JsonObject result = api.checkBreach(password);

                Platform.runLater(() -> {
                    boolean breached = result.get("is_breached").getAsBoolean();
                    int count = result.get("breach_count").getAsInt();

                    if (breached) {
                        breachResultLabel.setText("BREACHED");
                        breachResultLabel.setStyle("-fx-text-fill: #f44336; -fx-font-weight: bold;");
                        breachCountLabel.setText("Found in " + String.format("%,d", count) + " data breaches");
                    } else {
                        breachResultLabel.setText("NOT FOUND");
                        breachResultLabel.setStyle("-fx-text-fill: #4caf50; -fx-font-weight: bold;");
                        breachCountLabel.setText("Not found in any known breaches");
                    }

                    if (result.has("error")) {
                        breachResultLabel.setText("ERROR");
                        breachCountLabel.setText(result.get("error").getAsString());
                    }

                    breachCheckButton.setDisable(false);
                });

            } catch (Exception e) {
                Platform.runLater(() -> {
                    breachResultLabel.setText("Error: engine offline");
                    breachCheckButton.setDisable(false);
                });
            }
        }).start();
    }

    @FXML
    private void browseDirectory() {
        DirectoryChooser chooser = new DirectoryChooser();
        chooser.setTitle("Select Directory to Scan");
        File dir = chooser.showDialog(directoryField.getScene().getWindow());
        if (dir != null) {
            directoryField.setText(dir.getAbsolutePath());
        }
    }

    @FXML
    private void startCodeScan() {
        String directory = directoryField.getText().trim();
        if (directory.isEmpty()) {
            codeScanStatusLabel.setText("Pick a directory first");
            return;
        }

        codeScanButton.setDisable(true);
        codeScanStatusLabel.setText("Scanning...");
        codeScanResults.clear();

        new Thread(() -> {
            try {
                JsonObject result = api.codeScan(directory);

                Platform.runLater(() -> {
                    if (result.has("error")) {
                        codeScanStatusLabel.setText("Error: " + result.get("error").getAsString());
                    } else {
                        int total = result.get("total_findings").getAsInt();
                        codeScanStatusLabel.setText("Done - " + total + " findings");

                        JsonArray findings = result.getAsJsonArray("findings");
                        StringBuilder sb = new StringBuilder();

                        for (int i = 0; i < findings.size(); i++) {
                            JsonObject f = findings.get(i).getAsJsonObject();
                            sb.append("[").append(f.get("risk_level").getAsString().toUpperCase()).append("] ");
                            sb.append(f.get("pattern").getAsString()).append("\n");
                            sb.append("  File: ").append(f.get("file").getAsString());
                            sb.append(" (line ").append(f.get("line").getAsInt()).append(")\n");
                            sb.append("  Code: ").append(f.get("snippet").getAsString()).append("\n\n");
                        }

                        if (total == 0) {
                            sb.append("No hardcoded credentials found.");
                        }

                        codeScanResults.setText(sb.toString());
                    }
                    codeScanButton.setDisable(false);
                });

            } catch (Exception e) {
                Platform.runLater(() -> {
                    codeScanStatusLabel.setText("Error: engine offline");
                    codeScanButton.setDisable(false);
                });
            }
        }).start();
    }
}
