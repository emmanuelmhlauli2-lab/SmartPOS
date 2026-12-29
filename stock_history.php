<?php

require_once __DIR__ . "/auth_check.php";

// Admin and Branch Manager only.
$is_admin = ($_SESSION["role"] === "admin");
$is_manager = ($_SESSION["role"] === "branch_manager");

if (!$is_admin && !$is_manager) {
    http_response_code(403);
    exit("Access denied. You are not allowed to view stock history.");
}

header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
header("Pragma: no-cache");

// Escape output.
function e($value)
{
    return htmlspecialchars((string)$value, ENT_QUOTES, "UTF-8");
}

$branch_id = (int)($_SESSION["branch_id"] ?? 0);
$business_name = "SmartPOS";
$manager_branch = "";
$result = null;
$stmt = null;

// Get business name.
$business_result = $conn->query(
    "SELECT business_name FROM business_settings LIMIT 1"
);

if ($business_result && $business = $business_result->fetch_assoc()) {
    $business_name = $business["business_name"];
}

// Verify manager's assigned branch.
if ($is_manager) {

    if ($branch_id <= 0) {
        http_response_code(403);
        exit("Access denied. No branch is assigned to your account.");
    }

    $stmt = $conn->prepare(
        "SELECT branch_name
         FROM branches
         WHERE branch_id = ?
         AND status = 'active'
         LIMIT 1"
    );

    if (!$stmt) {
        error_log("Stock history branch query preparation failed.");
        http_response_code(500);
        exit("Could not verify branch information.");
    }

    $stmt->bind_param("i", $branch_id);
    $stmt->execute();

    $branch_result = $stmt->get_result();
    $branch = $branch_result->fetch_assoc();

    $stmt->close();

    if (!$branch) {
        http_response_code(403);
        exit("Access denied. Your assigned branch is unavailable.");
    }

    $manager_branch = $branch["branch_name"];
}

// Retrieve stock adjustment history.
if ($is_admin) {

    // Main Owner sees all branches.
    $sql = "
        SELECT
            sa.adjustment_id,
            b.branch_name,
            p.product_name,
            u.full_name,
            u.username,
            sa.adjustment_type,
            sa.quantity,
            sa.reason,
            sa.adjusted_at

        FROM stock_adjustments sa

        INNER JOIN products p
            ON sa.product_id = p.product_id

        INNER JOIN users u
            ON sa.user_id = u.user_id

        INNER JOIN branches b
            ON sa.branch_id = b.branch_id

        ORDER BY sa.adjusted_at DESC
    ";

    $result = $conn->query($sql);

} else {

    // Branch Manager sees only their assigned branch.
    $stmt = $conn->prepare(
        "SELECT
            sa.adjustment_id,
            b.branch_name,
            p.product_name,
            u.full_name,
            u.username,
            sa.adjustment_type,
            sa.quantity,
            sa.reason,
            sa.adjusted_at

         FROM stock_adjustments sa

         INNER JOIN products p
            ON sa.product_id = p.product_id

         INNER JOIN users u
            ON sa.user_id = u.user_id

         INNER JOIN branches b
            ON sa.branch_id = b.branch_id

         WHERE sa.branch_id = ?

         ORDER BY sa.adjusted_at DESC"
    );

    if (!$stmt) {
        error_log("Stock history query preparation failed.");
        http_response_code(500);
        exit("Could not retrieve stock adjustment history.");
    }

    $stmt->bind_param("i", $branch_id);
    $stmt->execute();

    $result = $stmt->get_result();
}

if (!$result) {
    error_log("Stock history retrieval failed.");
    http_response_code(500);
    exit("Could not retrieve stock adjustment history.");
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>Stock History - <?php echo e($business_name); ?></title>

    <style>

        body {
            font-family: Arial, sans-serif;
            background: #f2f4f7;
            margin: 0;
        }

        .header {
            background: #17365d;
            color: white;
            padding: 20px;
        }

        .container {
            max-width: 1200px;
            margin: 30px auto;
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.08);
        }

        h2 {
            color: #17365d;
        }

        .branch-info {
            background: #eef3f8;
            padding: 12px;
            border-radius: 5px;
            margin: 15px 0;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }

        th, td {
            padding: 12px;
            border-bottom: 1px solid #ddd;
            text-align: left;
        }

        th {
            background: #17365d;
            color: white;
        }

        tr:hover {
            background: #f5f7fa;
        }

        .stock-in {
            color: green;
            font-weight: bold;
        }

        .stock-out {
            color: red;
            font-weight: bold;
        }

        .back {
            display: inline-block;
            margin-top: 20px;
            color: #17365d;
            text-decoration: none;
        }

        .empty {
            padding: 20px;
            background: #fff3cd;
            color: #856404;
            border-radius: 5px;
        }

        .table-wrapper {
            overflow-x: auto;
        }

        @media(max-width: 700px) {

            .container {
                margin: 10px;
                padding: 15px;
            }

            table {
                font-size: 12px;
            }

            th, td {
                padding: 7px;
            }

        }

    </style>

</head>

<body>

<div class="header">

    <h2><?php echo e($business_name); ?></h2>

    <p>Stock Adjustment History</p>

</div>

<div class="container">

    <h2>Stock Adjustment Records</h2>

    <?php if ($is_admin): ?>

        <div class="branch-info">
            Main Owner: Viewing stock adjustments across all branches.
        </div>

    <?php else: ?>

        <div class="branch-info">

            Assigned Branch:
            <?php echo e($manager_branch); ?>

        </div>

    <?php endif; ?>

    <?php if ($result->num_rows > 0): ?>

        <div class="table-wrapper">

            <table>

                <thead>

                    <tr>
                        <th>ID</th>
                        <th>Branch</th>
                        <th>Product</th>
                        <th>Adjustment</th>
                        <th>Quantity</th>
                        <th>Reason</th>
                        <th>Adjusted By</th>
                        <th>Date and Time</th>
                    </tr>

                </thead>

                <tbody>

                    <?php while ($row = $result->fetch_assoc()): ?>

                        <tr>

                            <td>
                                <?php echo (int)$row["adjustment_id"]; ?>
                            </td>

                            <td>
                                <?php echo e($row["branch_name"]); ?>
                            </td>

                            <td>
                                <?php echo e($row["product_name"]); ?>
                            </td>

                            <td class="<?php
                                echo $row["adjustment_type"] === "stock_in"
                                    ? "stock-in"
                                    : "stock-out";
                            ?>">

                                <?php
                                echo $row["adjustment_type"] === "stock_in"
                                    ? "Stock In"
                                    : "Stock Out";
                                ?>

                            </td>

                            <td>
                                <?php echo (int)$row["quantity"]; ?>
                            </td>

                            <td>
                                <?php echo e($row["reason"]); ?>
                            </td>

                            <td>
                                <?php
                                echo e(
                                    $row["full_name"] !== ""
                                        ? $row["full_name"]
                                        : $row["username"]
                                );
                                ?>
                            </td>

                            <td>
                                <?php echo e($row["adjusted_at"]); ?>
                            </td>

                        </tr>

                    <?php endwhile; ?>

                </tbody>

            </table>

        </div>

    <?php else: ?>

        <div class="empty">
            No stock adjustment records found.
        </div>

    <?php endif; ?>

    <a class="back" href="dashboard.php">
        &larr; Back to Dashboard
    </a>

</div>

</body>
</html>

<?php

if ($stmt) {
    $stmt->close();
}

$conn->close();

?>