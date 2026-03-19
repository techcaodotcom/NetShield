package com.netshield.services;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import okhttp3.*;

import java.io.IOException;
import java.util.concurrent.TimeUnit;

public class ApiClient {

    private static String BASE_URL = "http://localhost:5000/api";
    private final OkHttpClient client;
    private final Gson gson;

    public ApiClient() {
        this.client = new OkHttpClient.Builder()
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(120, TimeUnit.SECONDS)  // scans can take a while
                .build();
        this.gson = new Gson();
    }

    public void setBaseUrl(String url) {
        BASE_URL = url;
    }

    public String getBaseUrl() {
        return BASE_URL;
    }

    // ping the python engine
    public boolean ping() {
        try {
            Request req = new Request.Builder().url(BASE_URL + "/ping").get().build();
            Response resp = client.newCall(req).execute();
            boolean ok = resp.isSuccessful();
            resp.close();
            return ok;
        } catch (IOException e) {
            return false;
        }
    }

    // start a port scan
    public JsonObject startScan(String target, int portStart, int portEnd, String scanType) throws IOException {
        JsonObject body = new JsonObject();
        body.addProperty("target", target);
        body.addProperty("port_start", portStart);
        body.addProperty("port_end", portEnd);
        body.addProperty("scan_type", scanType);

        return postJson("/scan/ports", body);
    }

    // get scan results
    public JsonObject getScan(int scanId) throws IOException {
        return getJson("/scan/" + scanId);
    }

    // get all scans
    public JsonArray getScans() throws IOException {
        return getJsonArray("/scans");
    }

    // check password strength
    public JsonObject checkPassword(String password) throws IOException {
        JsonObject body = new JsonObject();
        body.addProperty("password", password);
        return postJson("/password/check", body);
    }

    // check password breach
    public JsonObject checkBreach(String password) throws IOException {
        JsonObject body = new JsonObject();
        body.addProperty("password", password);
        return postJson("/password/breach", body);
    }

    // scan directory for hardcoded creds
    public JsonObject codeScan(String directory) throws IOException {
        JsonObject body = new JsonObject();
        body.addProperty("directory", directory);
        return postJson("/code-scan", body);
    }

    // get reports
    public JsonArray getReports() throws IOException {
        return getJsonArray("/reports");
    }

    // generate a report
    public JsonObject generateReport(String type) throws IOException {
        JsonObject body = new JsonObject();
        body.addProperty("type", type);
        return postJson("/reports/generate", body);
    }

    // dashboard stats
    public JsonObject getDashboardStats() throws IOException {
        return getJson("/dashboard/stats");
    }

    // ---- helpers ----

    private JsonObject getJson(String endpoint) throws IOException {
        Request req = new Request.Builder()
                .url(BASE_URL + endpoint)
                .get()
                .build();
        Response resp = client.newCall(req).execute();
        String responseBody = resp.body().string();
        resp.close();
        return JsonParser.parseString(responseBody).getAsJsonObject();
    }

    private JsonArray getJsonArray(String endpoint) throws IOException {
        Request req = new Request.Builder()
                .url(BASE_URL + endpoint)
                .get()
                .build();
        Response resp = client.newCall(req).execute();
        String responseBody = resp.body().string();
        resp.close();
        return JsonParser.parseString(responseBody).getAsJsonArray();
    }

    private JsonObject postJson(String endpoint, JsonObject body) throws IOException {
        RequestBody reqBody = RequestBody.create(
                gson.toJson(body),
                MediaType.parse("application/json")
        );
        Request req = new Request.Builder()
                .url(BASE_URL + endpoint)
                .post(reqBody)
                .build();
        Response resp = client.newCall(req).execute();
        String responseBody = resp.body().string();
        resp.close();
        return JsonParser.parseString(responseBody).getAsJsonObject();
    }
}
