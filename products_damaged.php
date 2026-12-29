<?php
session_start();

if (!isset($_SESSION["user_id"])) {
    header("Location: index.php");
    exit();
}

require_once "db_connect.php";

$message = $_SESSION["flash_message"] ?? "";
$message_type = $_SESSION["flash_type"] ?? "";

unset($_SESSION["flash_message"], $_SESSION["flash_type"]);

$is_admin = ($_SESSION["role"] === "admin");

// Generate CSRF token
if (empty($_SESSION["csrf_token"])) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

// Get business settings
$business_result = $conn->query(
    "SELECT * FROM business_settings LIMIT 1"
);

$business = $business_result ? $business_result->fetch_assoc() : null;

$business_name = $business ? $business["business_name"] : "SmartPOS";
$currency = $business ? $business["currency"] : "USD";

// Process submitted forms
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Only administrators can manage products
    if (!$is_admin) {
        http_response_code(403);
        exit("Access denied! Only administrators can manage products.");
    }

    // Verify CSRF token
    $submitted_token = $_POST["csrf_token"] ?? "";

    if (!is_string($submitted_token) ||
        !hash_equals($_SESSION["csrf_token"], $submitted_token)) {

        http_response_code(403);
        exit("Security verification failed. Please reload the page.");

    } else {

        // ADD PRODUCT
        if (isset($_POST["add_product"])) {

            $product_name = trim($_POST["product_name"] ?? "");
            $category_id = filter_var(
                $_POST["category_id"] ?? null,
                FILTER_VALIDATE_INT
            );

            $price = filter_var(
                $_POST["price"] ?? null,
                FILTER_VALIDATE_FLOAT
            );

            $quantity = filter_var(
                $_POST["quantity"] ?? null,
                FILTER_VALIDATE_INT
            );

            $cost_price = 0;

            if ($is_admin) {
                $cost_price = filter_var(
                    $_POST["cost_price"] ?? null,
                    FILTER_VALIDATE_FLOAT
                );
            }

            if (
                $product_name !== "" &&
                strlen($product_name) <= 100 &&
                $category_id !== false &&
                $category_id > 0 &&
                $price !== false &&
                $price >= 0 &&
                $quantity !== false &&
                $quantity >= 0 &&
                (!$is_admin || ($cost_price !== false && $cost_price >= 0))
            ) {

                $stmt = $conn->prepare(
                    "INSERT INTO products
                    (product_name, category_id, price, cost_price, quantity)
                    VALUES (?, ?, ?, ?, ?)"
