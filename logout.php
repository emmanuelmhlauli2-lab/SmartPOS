<?php
session_start();

require_once "db_connect.php";
require_once "activity_log.php";

// Record logout
if (isset($_SESSION["user_id"])) {

    logActivity(
        $conn,
        "Logout",
        "User successfully logged out of SmartPOS."
    );

}

// Close database connection
$conn->close();

// Destroy session
$_SESSION = array();
session_destroy();

// Return to login page
header("Location: index.php");
exit();
?>