package com.netshield.models;

public class PasswordCheck {
    private int score;
    private String rating;
    private int length;
    private double entropy;
    private boolean hasUppercase;
    private boolean hasLowercase;
    private boolean hasDigits;
    private boolean hasSpecial;
    private String[] feedback;

    // breach fields
    private boolean breached;
    private int breachCount;
    private String message;

    public PasswordCheck() {}

    // strength constructor
    public PasswordCheck(int score, String rating, String[] feedback) {
        this.score = score;
        this.rating = rating;
        this.feedback = feedback;
    }

    // getters and setters
    public int getScore() { return score; }
    public void setScore(int score) { this.score = score; }

    public String getRating() { return rating; }
    public void setRating(String rating) { this.rating = rating; }

    public int getLength() { return length; }
    public void setLength(int length) { this.length = length; }

    public double getEntropy() { return entropy; }
    public void setEntropy(double entropy) { this.entropy = entropy; }

    public boolean isHasUppercase() { return hasUppercase; }
    public void setHasUppercase(boolean val) { this.hasUppercase = val; }

    public boolean isHasLowercase() { return hasLowercase; }
    public void setHasLowercase(boolean val) { this.hasLowercase = val; }

    public boolean isHasDigits() { return hasDigits; }
    public void setHasDigits(boolean val) { this.hasDigits = val; }

    public boolean isHasSpecial() { return hasSpecial; }
    public void setHasSpecial(boolean val) { this.hasSpecial = val; }

    public String[] getFeedback() { return feedback; }
    public void setFeedback(String[] feedback) { this.feedback = feedback; }

    public boolean isBreached() { return breached; }
    public void setBreached(boolean breached) { this.breached = breached; }

    public int getBreachCount() { return breachCount; }
    public void setBreachCount(int count) { this.breachCount = count; }

    public String getMessage() { return message; }
    public void setMessage(String msg) { this.message = msg; }
}
