<?php

// ==========================================
// SMARTPOS CENTRAL AUTHENTICATION CHECK
// ==========================================

// Start session if it has not already started.
if (session_status() === PHP_SESSION_NONE) {

    ini_set("session.use_strict_mode", "1");
    ini_set("session.use_only_cookies", "1");
    ini_set("session.use_trans_sid", "0");

    $isHttps = (
        !empty($_SERVER["HTTPS"]) &&
        $_SERVER["HTTPS"] !== "off"
    );

    session_set_cookie_params([
        "lifetime" => 0,
        "path" => "/",
        "secure" => $isHttps,
        "httponly" => true,
        "samesite" => "Lax"
    ]);

    session_start();
}


// ==========================================
// CHECK LOGIN SESSION
// ==========================================

if (
    !isset($_SESSION["user_id"]) ||
    !filter_var(
        $_SESSION["user_id"],
        FILTER_VALIDATE_INT
    )
) {

    header("Location: index.php");
    exit();

}


// ==========================================
// CONNECT TO DATABASE
// ==========================================

require_once __DIR__ . "/db_connect.php";


// ==========================================
// VERIFY CURRENT EMPLOYEE ACCOUNT
// ==========================================

$user_id = (int)$_SESSION["user_id"];

$stmt = $conn->prepare(
    "SELECT
        u.user_id,
        u.username,
        u.role,
        u.account_status,
        u.branch_id,
        b.branch_name,
        b.status AS branch_status

     FROM users u

     LEFT JOIN branches b
        ON u.branch_id = b.branch_id

     WHERE u.user_id = ?

     LIMIT 1"
);

if (!$stmt) {

    error_log("SmartPOS authorization query failed.");

    http_response_code(500);

    exit("Unable to verify your account.");

}

$stmt->bind_param("i", $user_id);

$stmt->execute();

$result = $stmt->get_result();

$user = $result->fetch_assoc();

$stmt->close();


// ==========================================
// INVALIDATE INVALID ACCOUNTS
// ==========================================

if (
    !$user ||
    $user["account_status"] !== "active"
) {

    session_unset();
    session_destroy();

    header("Location: index.php");
    exit();

}


// ==========================================
// VERIFY EMPLOYEE ROLE
// ==========================================

$allowedRoles = [
    "admin",
    "branch_manager",
    "cashier"
];

if (!in_array($user["role"], $allowedRoles, true)) {

    session_unset();
    session_destroy();

    header("Location: index.php");
    exit();

}


// ==========================================
// VERIFY BRANCH ASSIGNMENT
// ==========================================

$isAdmin = ($user["role"] === "admin");

if (!$isAdmin) {

    if (
        $user["branch_id"] === null ||
        $user["branch_status"] !== "active"
    ) {

        session_unset();
        session_destroy();

        header("Location: index.php");
        exit();

    }

}


// ==========================================
// REFRESH SESSION INFORMATION
// ==========================================

$_SESSION["user_id"] = (int)$user["user_id"];

$_SESSION["username"] = $user["username"];

$_SESSION["role"] = $user["role"];

$_SESSION["branch_id"] = $user["branch_id"];

$_SESSION["branch_name"] = $user["branch_name"] ?? "";

?>