package com.netshield.controllers;

import com.netshield.App;
import com.netshield.services.ApiClient;
import com.netshield.services.DatabaseService;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;

public class SettingsController {

    @FXML private TextField apiUrlField;
    @FXML private TextField defaultPortStartField;
    @FXML private TextField defaultPortEndField;
    @FXML private ToggleButton themeToggle;
    @FXML private Label apiStatusLabel;
    @FXML private Label dbStatusLabel;
    @FXML private Label saveStatusLabel;

    private final ApiClient api = new ApiClient();
    private final DatabaseService db = new DatabaseService();

    @FXML
    public void initialize() {
        apiUrlField.setText(api.getBaseUrl());
        defaultPortStartField.setText("1");
        defaultPortEndField.setText("1024");
    }

    @FXML
    private void testApiConnection() {
        boolean ok = api.ping();
        if (ok) {
            apiStatusLabel.setText("Connected");
            apiStatusLabel.setStyle("-fx-text-fill: #4caf50;");
        } else {
            apiStatusLabel.setText("Offline");
            apiStatusLabel.setStyle("-fx-text-fill: #f44336;");
        }
    }

    @FXML
    private void testDbConnection() {
        boolean ok = db.testConnection();
        if (ok) {
            dbStatusLabel.setText("Connected");
            dbStatusLabel.setStyle("-fx-text-fill: #4caf50;");
        } else {
            dbStatusLabel.setText("Failed");
            dbStatusLabel.setStyle("-fx-text-fill: #f44336;");
        }
    }

    @FXML
    private void saveSettings() {
        String url = apiUrlField.getText().trim();
        if (!url.isEmpty()) {
            api.setBaseUrl(url);
        }
        saveStatusLabel.setText("Settings saved");
    }

    @FXML
    private void toggleTheme() {
        var scene = App.getScene();
        if (scene == null) return;

        var sheets = scene.getStylesheets();
        String darkSheet = getClass().getResource("/styles/dark.css").toExternalForm();

        if (themeToggle.isSelected()) {
            themeToggle.setText("Dark Mode");
            if (!sheets.contains(darkSheet)) {
                sheets.add(darkSheet);
            }
        } else {
            themeToggle.setText("Light Mode");
            sheets.remove(darkSheet);
        }
    }
}
