<?php

require_once __DIR__ . "/auth_check.php";
require_once __DIR__ . "/db_connect.php";

// Prevent browser caching of financial information.
header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
header("Pragma: no-cache");

// Identify user role.
$role = $_SESSION["role"] ?? "";
$user_branch_id = (int)($_SESSION["branch_id"] ?? 0);

$is_admin = ($role === "admin");
$is_manager = ($role === "branch_manager");

// Only administrators and branch managers can view returns history.
if (!$is_admin && !$is_manager) {
    http_response_code(403);
    exit("Access denied. You are not allowed to view returns history.");
}

// Branch managers must have a valid assigned branch.
if ($is_manager && $user_branch_id <= 0) {
    http_response_code(403);
    exit("Access denied. Your account has no assigned branch.");
}

// Escape output.
function e($value) {
    return htmlspecialchars((string)$value, ENT_QUOTES, "UTF-8");
}

// Bind dynamic prepared statement parameters.
function bindDynamicParams($stmt, $types, &$params) {

    if (empty($params)) {
        return;
    }

    $references = [];

    foreach ($params as $key => &$value) {
        $references[$key] = &$value;
    }

    array_unshift($references, $types);

    call_user_func_array(
        [$stmt, "bind_param"],
        $references
    );
}

// Read filters.
$sale_id = trim($_GET["sale_id"] ?? "");
$start_date = trim($_GET["start_date"] ?? "");
$end_date = trim($_GET["end_date"] ?? "");

$error = "";

// Validate Sale ID.
if ($sale_id !== "" && (!ctype_digit($sale_id) || (int)$sale_id <= 0)) {
    $error = "Please enter a valid Sale ID.";
}

// Validate dates.
if (
    $start_date !== "" &&
    !DateTime::createFromFormat("Y-m-d", $start_date)
) {
    $error = "Please enter a valid start date.";
}

if (
    $end_date !== "" &&
    !DateTime::createFromFormat("Y-m-d", $end_date)
) {
    $error = "Please enter a valid end date.";
}

if (
    $start_date !== "" &&
    $end_date !== "" &&
    $start_date > $end_date
) {
    $error = "The start date cannot be after the end date.";
}

// Build the shared WHERE conditions.
$where = " WHERE 1=1 ";

$params = [];
$types = "";

// Restrict branch managers to their own branch.
if ($is_manager) {
    $where .= " AND s.branch_id = ? ";
    $params[] = $user_branch_id;
    $types .= "i";
}

// Sale ID filter.
if ($sale_id !== "" && $error === "") {
    $where .= " AND sr.sale_id = ? ";
    $params[] = (int)$sale_id;
    $types .= "i";
}

// Start date filter.
if ($start_date !== "" && $error === "") {
    $where .= " AND sr.return_date >= ? ";
    $params[] = $start_date . " 00:00:00";
    $types .= "s";
}

// End date filter.
if ($end_date !== "" && $error === "") {
    $where .= " AND sr.return_date < DATE_ADD(?, INTERVAL 1 DAY) ";
    $params[] = $end_date;
    $types .= "s";
}

// Fetch returns.
$returns = [];
$total_refunds = 0;
$total_returns = 0;

if ($error === "") {

    $sql = "
        SELECT
            sr.return_id,
            sr.sale_id,
            sr.user_id,
            sr.total_refund,
            sr.refund_method,
            sr.reason,
            sr.return_date,
            u.username,
            s.branch_id,
            b.branch_name

        FROM sales_returns sr

        INNER JOIN sales s
            ON sr.sale_id = s.sale_id

        LEFT JOIN users u
            ON sr.user_id = u.user_id

        LEFT JOIN branches b
            ON s.branch_id = b.branch_id

        $where

        ORDER BY sr.return_date DESC
    ";

    $stmt = $conn->prepare($sql);

    if (!$stmt) {
        exit("Unable to load returns history.");
    }

    bindDynamicParams($stmt, $types, $params);

    $stmt->execute();

    $result = $stmt->get_result();

    while ($row = $result->fetch_assoc()) {
        $returns[] = $row;
    }

    $stmt->close();

    // Calculate total refunds using the same branch and filters.
    $total_sql = "
        SELECT
            COUNT(*) AS total_returns,
            COALESCE(SUM(sr.total_refund), 0) AS total_refunds

        FROM sales_returns sr

        INNER JOIN sales s
            ON sr.sale_id = s.sale_id

        $where
    ";

    $total_stmt = $conn->prepare($total_sql);

    if (!$total_stmt) {
        exit("Unable to calculate refund totals.");
    }

    bindDynamicParams($total_stmt, $types, $params);

    $total_stmt->execute();

    $total_result = $total_stmt->get_result();

    $total_data = $total_result->fetch_assoc();

    $total_returns = (int)$total_data["total_returns"];
    $total_refunds = (float)$total_data["total_refunds"];

    $total_stmt->close();
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">

<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>SmartPOS - Returns History</title>

<style>

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    padding: 20px;
    background: #f2f4f7;
    font-family: Arial, sans-serif;
    color: #333;
}

.container {
    max-width: 1250px;
    margin: auto;
}

.header {
    background: #17365d;
    color: white;
    padding: 22px;
    border-radius: 8px;
    margin-bottom: 20px;
}

.header h2 {
    margin: 0 0 8px;
}

.back-link {
    display: inline-block;
    margin-bottom: 15px;
    color: #17365d;
    text-decoration: none;
    font-weight: bold;
}

.back-link:hover {
    text-decoration: underline;
}

.summary {
    display: flex;
    gap: 20px;
    flex-wrap: wrap;
    margin-bottom: 20px;
}

.summary-card {
    background: white;
    padding: 20px;
    border-radius: 8px;
    flex: 1;
    min-width: 200px;
    box-shadow: 0 2px 6px rgba(0,0,0,0.08);
}

.summary-card h3 {
    margin: 0 0 10px;
    color: #666;
    font-size: 15px;
}

.summary-card p {
    margin: 0;
    font-size: 24px;
    font-weight: bold;
    color: #17365d;
}

.filter-box {
    background: white;
    padding: 20px;
    border-radius: 8px;
    margin-bottom: 20px;
}

.filter-form {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: end;
}

.form-group {
    flex: 1;
    min-width: 160px;
}

label {
    display: block;
    margin-bottom: 6px;
    font-weight: bold;
}

input {
    width: 100%;
    padding: 10px;
    border: 1px solid #ccc;
    border-radius: 5px;
}

button,
.reset-button {
    padding: 11px 18px;
    border: none;
    border-radius: 5px;
    background: #17365d;
    color: white;
    cursor: pointer;
    text-decoration: none;
    display: inline-block;
}

button:hover,
.reset-button:hover {
    background: #244d7d;
}

.table-box {
    background: white;
    padding: 20px;
    border-radius: 8px;
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 900px;
}

th,
td {
    padding: 12px;
    border-bottom: 1px solid #ddd;
    text-align: left;
    vertical-align: top;
}

th {
    background: #17365d;
    color: white;
}

tr:hover {
    background: #f7f9fc;
}

.products {
    font-size: 13px;
    line-height: 1.7;
}

.amount {
    font-weight: bold;
    color: #198754;
}

.error {
    padding: 12px;
    background: #f8d7da;
    color: #842029;
    border-radius: 5px;
    margin-bottom: 15px;
}

.empty {
    text-align: center;
    padding: 25px;
    color: #777;
}

@media(max-width: 600px) {

    body {
        padding: 10px;
    }

    .header {
        padding: 16px;
    }

    .summary-card {
        min-width: 100%;
    }

}

</style>

</head>

<body>

<div class="container">

<a href="dashboard.php" class="back-link">
    &larr; Back to Dashboard
</a>

<div class="header">

    <h2>SmartPOS - Returns History</h2>

    <p>
        <?php if ($is_admin): ?>

            Main Owner - All Branches

        <?php else: ?>

            Branch Manager - Assigned Branch Only

        <?php endif; ?>
    </p>

</div>

<?php if ($error !== ""): ?>

    <div class="error">
        <?= e($error) ?>
    </div>

<?php endif; ?>

<div class="summary">

    <div class="summary-card">

        <h3>Total Returns</h3>

        <p><?= number_format($total_returns) ?></p>

    </div>

    <div class="summary-card">

        <h3>Total Refunds</h3>

        <p>$<?= number_format($total_refunds, 2) ?></p>

    </div>

</div>

<div class="filter-box">

    <h3>Filter Returns</h3>

    <form method="GET" class="filter-form">

        <div class="form-group">

            <label>Sale ID</label>

            <input
                type="number"
                name="sale_id"
                min="1"
                value="<?= e($sale_id) ?>"
                placeholder="Enter Sale ID"
            >

        </div>

        <div class="form-group">

            <label>Start Date</label>

            <input
                type="date"
                name="start_date"
                value="<?= e($start_date) ?>"
            >

        </div>

        <div class="form-group">

            <label>End Date</label>

            <input
                type="date"
                name="end_date"
                value="<?= e($end_date) ?>"
            >

        </div>

        <button type="submit">
            Search
        </button>

        <a href="returns_history.php" class="reset-button">
            Reset
        </a>

    </form>

</div>

<div class="table-box">

    <h3>Registered Returns</h3>

    <table>

        <thead>

            <tr>

                <th>Return ID</th>

                <th>Sale ID</th>

                <?php if ($is_admin): ?>

                    <th>Branch</th>

                <?php endif; ?>

                <th>Cashier</th>

                <th>Refund Amount</th>

                <th>Method</th>

                <th>Reason</th>

                <th>Products Returned</th>

                <th>Date</th>

            </tr>

        </thead>

        <tbody>

        <?php if (empty($returns)): ?>

            <tr>

                <td
                    colspan="<?= $is_admin ? 9 : 8 ?>"
                    class="empty"
                >

                    No returns found.

                </td>

            </tr>

        <?php else: ?>

            <?php foreach ($returns as $return): ?>

                <tr>

                    <td>
                        <?= (int)$return["return_id"] ?>
                    </td>

                    <td>
                        <?= (int)$return["sale_id"] ?>
                    </td>

                    <?php if ($is_admin): ?>

                        <td>
                            <?= e($return["branch_name"] ?? "Unknown") ?>
                        </td>

                    <?php endif; ?>

                    <td>
                        <?= e($return["username"] ?? "Unknown") ?>
                    </td>

                    <td class="amount">

                        $<?= number_format(
                            (float)$return["total_refund"],
                            2
                        ) ?>

                    </td>

                    <td>
                        <?= e(ucwords(str_replace(
                            "_",
                            " ",
                            $return["refund_method"]
                        ))) ?>
                    </td>

                    <td>
                        <?= e($return["reason"]) ?>
                    </td>

                    <td class="products">

                        <?php

                        $item_sql = "
                            SELECT
                                p.product_name,
                                ri.quantity,
                                ri.unit_price,
                                ri.subtotal

                            FROM return_items ri

                            INNER JOIN products p
                                ON ri.product_id = p.product_id

                            WHERE ri.return_id = ?

                            ORDER BY ri.return_item_id ASC
                        ";

                        $item_stmt = $conn->prepare($item_sql);

                        $return_id = (int)$return["return_id"];

                        $item_stmt->bind_param("i", $return_id);

                        $item_stmt->execute();

                        $item_result = $item_stmt->get_result();

                        if ($item_result->num_rows > 0):

                            while ($item = $item_result->fetch_assoc()):

                        ?>

                                <?= e($item["product_name"]) ?>

                                (Qty: <?= (int)$item["quantity"] ?>)

                                - $<?= number_format(
                                    (float)$item["subtotal"],
                                    2
                                ) ?>

                                <br>

                        <?php

                            endwhile;

                        else:

                        ?>

                            No product details available.

                        <?php

                        endif;

                        $item_stmt->close();

                        ?>

                    </td>

                    <td>
                        <?= e($return["return_date"]) ?>
                    </td>

                </tr>

            <?php endforeach; ?>

        <?php endif; ?>

        </tbody>

    </table>

</div>

</div>

</body>

</html>