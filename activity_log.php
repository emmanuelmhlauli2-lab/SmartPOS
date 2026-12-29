<?php

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

function logActivity(
    $conn,
    $action,
    $description = "",
    $affectedBranchId = null
) {

    try {

        // Verify logged-in employee
        $user_id = filter_var(
            $_SESSION["user_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        if ($user_id === false || !$user_id || $user_id <= 0) {
            error_log("Activity log rejected: Invalid user session.");
            return false;
        }

        // Validate action
        $action = trim((string)$action);

        if ($action === "" || strlen($action) > 100) {
            error_log("Activity log rejected: Invalid action.");
            return false;
        }

        $description = (string)$description;

        // Retrieve current employee information
        $stmt = $conn->prepare(
            "SELECT username, role, branch_id
             FROM users
             WHERE user_id = ?
             LIMIT 1"
        );

        $stmt->bind_param("i", $user_id);
        $stmt->execute();

        $result = $stmt->get_result();

        $user = $result->fetch_assoc();

        $stmt->close();

        if (!$user) {
            error_log("Activity log rejected: User no longer exists.");
            return false;
        }

        // Always use the current database username
        $username = $user["username"];

        // Determine the correct branch
        if ($user["role"] === "admin") {

            // Main Owner activities are branch-neutral by default
            $branch_id = null;

            // Admin may optionally specify an affected branch
            if ($affectedBranchId !== null) {

                $validated_branch = filter_var(
                    $affectedBranchId,
                    FILTER_VALIDATE_INT
                );

                if (
                    $validated_branch === false ||
                    $validated_branch <= 0
                ) {
                    error_log("Activity log rejected: Invalid branch.");
                    return false;
                }

                $branch_id = $validated_branch;
            }

        } else {

            // Managers and cashiers use their assigned database branch
            $branch_id = $user["branch_id"] !== null
                ? (int)$user["branch_id"]
                : null;

            // Prevent non-admin users from logging another branch
            // as their own activity.
            if ($affectedBranchId !== null) {

                $validated_branch = filter_var(
                    $affectedBranchId,
                    FILTER_VALIDATE_INT
                );

                if (
                    $validated_branch === false ||
                    $validated_branch !== $branch_id
                ) {
                    error_log("Activity log rejected: Branch mismatch.");
                    return false;
                }

            }

        }

        // Capture IP address
        $ip_address = $_SERVER["REMOTE_ADDR"] ?? null;

        // Insert activity record
        if ($branch_id === null) {

            $stmt = $conn->prepare(
                "INSERT INTO activity_logs
                (
                    user_id,
                    username,
                    action,
                    description,
                    ip_address
                )
                VALUES (?, ?, ?, ?, ?)"
            );

            $stmt->bind_param(
                "issss",
                $user_id,
                $username,
                $action,
                $description,
                $ip_address
            );

        } else {

            $stmt = $conn->prepare(
                "INSERT INTO activity_logs
                (
                    user_id,
                    username,
                    action,
                    description,
                    ip_address,
                    branch_id
                )
                VALUES (?, ?, ?, ?, ?, ?)"
            );

            $stmt->bind_param(
                "issssi",
                $user_id,
                $username,
                $action,
                $description,
                $ip_address,
                $branch_id
            );

        }

        $success = $stmt->execute();

        if (!$success) {
            error_log("Activity logging failed: " . $stmt->error);
        }

        $stmt->close();

        return $success;

    } catch (Throwable $e) {

        error_log(
            "SmartPOS activity logging error: " . $e->getMessage()
        );

        return false;

    }

}

?>