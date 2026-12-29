<?php

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

try {

    // Load private database credentials
    $config = require __DIR__ . "/db_config.php";

    // Connect to the SmartPOS database
    $conn = new mysqli(
        $config["host"],
        $config["username"],
        $config["password"],
        $config["database"]
    );

    // Use secure character encoding
    $conn->set_charset("utf8mb4");

} catch (Throwable $e) {

    // Record technical details privately
    error_log("SmartPOS database connection error: " . $e->getMessage());

    // Do not expose database errors to users
    http_response_code(500);
    exit("SmartPOS is temporarily unavailable. Please try again later.");

}

?>