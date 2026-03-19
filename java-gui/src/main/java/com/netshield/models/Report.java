package com.netshield.models;

import javafx.beans.property.*;

public class Report {
    private final IntegerProperty reportId;
    private final StringProperty title;
    private final StringProperty reportType;
    private final StringProperty summary;
    private final IntegerProperty totalIssues;
    private final IntegerProperty criticalCount;
    private final IntegerProperty highCount;
    private final IntegerProperty mediumCount;
    private final IntegerProperty lowCount;
    private final StringProperty generatedAt;

    public Report(int id, String title, String type, String summary,
                  int total, int critical, int high, int medium, int low, String date) {
        this.reportId = new SimpleIntegerProperty(id);
        this.title = new SimpleStringProperty(title);
        this.reportType = new SimpleStringProperty(type);
        this.summary = new SimpleStringProperty(summary);
        this.totalIssues = new SimpleIntegerProperty(total);
        this.criticalCount = new SimpleIntegerProperty(critical);
        this.highCount = new SimpleIntegerProperty(high);
        this.mediumCount = new SimpleIntegerProperty(medium);
        this.lowCount = new SimpleIntegerProperty(low);
        this.generatedAt = new SimpleStringProperty(date);
    }

    public int getReportId() { return reportId.get(); }
    public String getTitle() { return title.get(); }
    public String getReportType() { return reportType.get(); }
    public String getSummary() { return summary.get(); }
    public int getTotalIssues() { return totalIssues.get(); }
    public int getCriticalCount() { return criticalCount.get(); }
    public int getHighCount() { return highCount.get(); }
    public int getMediumCount() { return mediumCount.get(); }
    public int getLowCount() { return lowCount.get(); }
    public String getGeneratedAt() { return generatedAt.get(); }

    public IntegerProperty reportIdProperty() { return reportId; }
    public StringProperty titleProperty() { return title; }
    public StringProperty reportTypeProperty() { return reportType; }
    public StringProperty summaryProperty() { return summary; }
    public IntegerProperty totalIssuesProperty() { return totalIssues; }
    public IntegerProperty criticalCountProperty() { return criticalCount; }
    public IntegerProperty highCountProperty() { return highCount; }
    public IntegerProperty mediumCountProperty() { return mediumCount; }
    public IntegerProperty lowCountProperty() { return lowCount; }
    public StringProperty generatedAtProperty() { return generatedAt; }
}
