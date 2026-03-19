package com.netshield;

import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import java.io.IOException;

public class MainController {

    @FXML private VBox sidebar;
    @FXML private StackPane contentArea;
    @FXML private Label titleLabel;

    @FXML private Button btnDashboard;
    @FXML private Button btnScan;
    @FXML private Button btnPassword;
    @FXML private Button btnReports;
    @FXML private Button btnSettings;

    private Button activeButton;

    @FXML
    public void initialize() {
        loadView("dashboard");
        setActiveButton(btnDashboard);
    }

    @FXML
    private void showDashboard() {
        loadView("dashboard");
        setActiveButton(btnDashboard);
        titleLabel.setText("Dashboard");
    }

    @FXML
    private void showScan() {
        loadView("scan");
        setActiveButton(btnScan);
        titleLabel.setText("Network Scanner");
    }

    @FXML
    private void showPassword() {
        loadView("password");
        setActiveButton(btnPassword);
        titleLabel.setText("Password Tools");
    }

    @FXML
    private void showReports() {
        loadView("reports");
        setActiveButton(btnReports);
        titleLabel.setText("Reports");
    }

    @FXML
    private void showSettings() {
        loadView("settings");
        setActiveButton(btnSettings);
        titleLabel.setText("Settings");
    }

    private void loadView(String viewName) {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/views/" + viewName + ".fxml"));
            Node view = loader.load();
            contentArea.getChildren().clear();
            contentArea.getChildren().add(view);
        } catch (IOException e) {
            System.err.println("Failed to load view: " + viewName);
            e.printStackTrace();
        }
    }

    private void setActiveButton(Button btn) {
        if (activeButton != null) {
            activeButton.getStyleClass().remove("sidebar-btn-active");
        }
        btn.getStyleClass().add("sidebar-btn-active");
        activeButton = btn;
    }
}
