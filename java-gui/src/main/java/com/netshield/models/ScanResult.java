package com.netshield.models;

import javafx.beans.property.*;

public class ScanResult {
    private final IntegerProperty port;
    private final StringProperty protocol;
    private final StringProperty service;
    private final StringProperty version;
    private final StringProperty riskLevel;
    private final StringProperty banner;

    public ScanResult(int port, String protocol, String service, String version, String riskLevel, String banner) {
        this.port = new SimpleIntegerProperty(port);
        this.protocol = new SimpleStringProperty(protocol != null ? protocol : "TCP");
        this.service = new SimpleStringProperty(service != null ? service : "Unknown");
        this.version = new SimpleStringProperty(version != null ? version : "-");
        this.riskLevel = new SimpleStringProperty(riskLevel != null ? riskLevel : "info");
        this.banner = new SimpleStringProperty(banner != null ? banner : "");
    }

    // getters
    public int getPort() { return port.get(); }
    public String getProtocol() { return protocol.get(); }
    public String getService() { return service.get(); }
    public String getVersion() { return version.get(); }
    public String getRiskLevel() { return riskLevel.get(); }
    public String getBanner() { return banner.get(); }

    // property accessors for TableView binding
    public IntegerProperty portProperty() { return port; }
    public StringProperty protocolProperty() { return protocol; }
    public StringProperty serviceProperty() { return service; }
    public StringProperty versionProperty() { return version; }
    public StringProperty riskLevelProperty() { return riskLevel; }
    public StringProperty bannerProperty() { return banner; }
}
