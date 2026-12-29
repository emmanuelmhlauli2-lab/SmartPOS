<?php

// ==========================================
// SMARTPOS REPORTS SECURITY
// ==========================================

ini_set("display_errors", "0");
error_reporting(E_ALL);

// Verify login, current account status and branch.
require_once __DIR__ . "/auth_check.php";

// ==========================================
// USER PERMISSIONS
// ==========================================

$role = $_SESSION["role"] ?? "";

$is_admin = ($role === "admin");
$is_manager = ($role === "branch_manager");

// Only Main Owner and Branch Managers can view reports.
if (!$is_admin && !$is_manager) {

    http_response_code(403);

    exit("Access denied. You are not allowed to view financial reports.");

}

// Get verified branch information.
$branch_id = (int)($_SESSION["branch_id"] ?? 0);

$branch_name = "";

// Verify Branch Manager assignment.
if ($is_manager) {

    $branch_stmt = $conn->prepare(
        "SELECT branch_name
         FROM branches
         WHERE branch_id = ?
         AND status = 'active'"
    );

    if (!$branch_stmt) {

        error_log("Reports branch verification failed.");

        http_response_code(500);

        exit("Reports are temporarily unavailable.");

    }

    $branch_stmt->bind_param("i", $branch_id);

    $branch_stmt->execute();

    $branch_result = $branch_stmt->get_result();

    if ($branch_result->num_rows !== 1) {

        $branch_stmt->close();

        session_unset();
        session_destroy();

        header("Location: index.php");

        exit();

    }

    $branch_name = $branch_result
        ->fetch_assoc()["branch_name"];

    $branch_stmt->close();

}
// Helper function for prepared report queries
// ==========================================
// SECURE PREPARED REPORT QUERY
// ==========================================

function reportQuery($conn, $sql, $types = "", $params = [])
{

    $stmt = $conn->prepare($sql);

    if (!$stmt) {

        error_log(
            "SmartPOS report preparation error: " .
            $conn->error
        );

        http_response_code(500);

        exit("Reports are temporarily unavailable.");

    }

    if ($types !== "") {

        $bind_arguments = [$types];

        foreach ($params as &$value) {

            $bind_arguments[] = &$value;

        }

        unset($value);

        $bound = call_user_func_array(
            [$stmt, "bind_param"],
            $bind_arguments
        );

        if (!$bound) {

            error_log(
                "SmartPOS report parameter binding failed."
            );

            $stmt->close();

            http_response_code(500);

            exit("Reports are temporarily unavailable.");

        }

    }

    if (!$stmt->execute()) {

        error_log(
            "SmartPOS report execution error: " .
            $stmt->error
        );

        $stmt->close();

        http_response_code(500);

        exit("Reports are temporarily unavailable.");

    }

    $result = $stmt->get_result();

    $stmt->close();

    if (!$result) {

        error_log("SmartPOS report result retrieval failed.");

        http_response_code(500);

        exit("Reports are temporarily unavailable.");

    }

    return $result;

}
// Get business currency
$currency = "USD";

$settings_result = $conn->query(
    "SELECT currency FROM business_settings LIMIT 1"
);

if ($settings_result && $settings_result->num_rows > 0) {
    $settings = $settings_result->fetch_assoc();
    $currency = $settings["currency"];
}

// Branch filtering condition
$sales_branch_condition = "";
$sales_types = "";
$sales_params = [];

if (!$is_admin) {

    $sales_branch_condition = " AND s.branch_id = ? ";

    $sales_types = "i";
    $sales_params[] = $branch_id;

}

// Get original sales summary
$summary_sql = "
    SELECT
        COUNT(*) AS total_sales,

        COALESCE(SUM(s.total_amount), 0) AS total_revenue,

        COALESCE(SUM(
            CASE WHEN DATE(s.sale_date) = CURDATE()
            THEN s.total_amount ELSE 0 END
        ), 0) AS daily_revenue,

        COALESCE(SUM(
            CASE WHEN YEARWEEK(s.sale_date, 1) = YEARWEEK(CURDATE(), 1)
            THEN s.total_amount ELSE 0 END
        ), 0) AS weekly_revenue,

        COALESCE(SUM(
            CASE WHEN YEAR(s.sale_date) = YEAR(CURDATE())
            AND MONTH(s.sale_date) = MONTH(CURDATE())
            THEN s.total_amount ELSE 0 END
        ), 0) AS monthly_revenue

    FROM sales s
    WHERE 1=1
    $sales_branch_condition
";

$summary_result = reportQuery(
    $conn,
    $summary_sql,
    $sales_types,
    $sales_params
);

$summary = $summary_result->fetch_assoc();

// Get refunds summary
$refund_sql = "
    SELECT
        COALESCE(SUM(sr.total_refund), 0) AS total_refunds,

        COALESCE(SUM(
            CASE WHEN DATE(sr.return_date) = CURDATE()
            THEN sr.total_refund ELSE 0 END
        ), 0) AS daily_refunds,

        COALESCE(SUM(
            CASE WHEN YEARWEEK(sr.return_date, 1) = YEARWEEK(CURDATE(), 1)
            THEN sr.total_refund ELSE 0 END
        ), 0) AS weekly_refunds,

        COALESCE(SUM(
            CASE WHEN YEAR(sr.return_date) = YEAR(CURDATE())
            AND MONTH(sr.return_date) = MONTH(CURDATE())
            THEN sr.total_refund ELSE 0 END
        ), 0) AS monthly_refunds

    FROM sales_returns sr

    INNER JOIN sales s
        ON sr.sale_id = s.sale_id

    WHERE 1=1
    $sales_branch_condition
";

$refund_result = reportQuery(
    $conn,
    $refund_sql,
    $sales_types,
    $sales_params
);

$refunds = $refund_result->fetch_assoc();

// Calculate revenue after refunds
$summary["total_revenue"] -= $refunds["total_refunds"];
$summary["daily_revenue"] -= $refunds["daily_refunds"];
$summary["weekly_revenue"] -= $refunds["weekly_refunds"];
$summary["monthly_revenue"] -= $refunds["monthly_refunds"];

// Get gross profit before returns
$profit_sql = "
    SELECT

        COALESCE(SUM(
            CASE WHEN si.unit_cost > 0
            THEN (si.unit_price - si.unit_cost) * si.quantity
            ELSE 0 END
        ), 0) AS total_profit,

        COALESCE(SUM(
            CASE WHEN si.unit_cost > 0
            AND DATE(s.sale_date) = CURDATE()
            THEN (si.unit_price - si.unit_cost) * si.quantity
            ELSE 0 END
        ), 0) AS daily_profit,

        COALESCE(SUM(
            CASE WHEN si.unit_cost > 0
            AND YEARWEEK(s.sale_date, 1) = YEARWEEK(CURDATE(), 1)
            THEN (si.unit_price - si.unit_cost) * si.quantity
            ELSE 0 END
        ), 0) AS weekly_profit,

        COALESCE(SUM(
            CASE WHEN si.unit_cost > 0
            AND YEAR(s.sale_date) = YEAR(CURDATE())
            AND MONTH(s.sale_date) = MONTH(CURDATE())
            THEN (si.unit_price - si.unit_cost) * si.quantity
            ELSE 0 END
        ), 0) AS monthly_profit

    FROM sale_items si

    INNER JOIN sales s
        ON si.sale_id = s.sale_id

    WHERE 1=1
    $sales_branch_condition
";

$profit_result = reportQuery(
    $conn,
    $profit_sql,
    $sales_types,
    $sales_params
);

$profit = $profit_result->fetch_assoc();

// Calculate profit reversed because of returns
$return_profit_sql = "
    SELECT

        COALESCE(SUM(
            CASE WHEN costs.unit_cost > 0
            THEN (ri.unit_price - costs.unit_cost) * ri.quantity
            ELSE 0 END
        ), 0) AS total_return_profit,

        COALESCE(SUM(
            CASE WHEN costs.unit_cost > 0
            AND DATE(sr.return_date) = CURDATE()
            THEN (ri.unit_price - costs.unit_cost) * ri.quantity
            ELSE 0 END
        ), 0) AS daily_return_profit,

        COALESCE(SUM(
            CASE WHEN costs.unit_cost > 0
            AND YEARWEEK(sr.return_date, 1) = YEARWEEK(CURDATE(), 1)
            THEN (ri.unit_price - costs.unit_cost) * ri.quantity
            ELSE 0 END
        ), 0) AS weekly_return_profit,

        COALESCE(SUM(
            CASE WHEN costs.unit_cost > 0
            AND YEAR(sr.return_date) = YEAR(CURDATE())
            AND MONTH(sr.return_date) = MONTH(CURDATE())
            THEN (ri.unit_price - costs.unit_cost) * ri.quantity
            ELSE 0 END
        ), 0) AS monthly_return_profit

    FROM return_items ri

    INNER JOIN sales_returns sr
        ON ri.return_id = sr.return_id

    INNER JOIN sales s
        ON sr.sale_id = s.sale_id

    LEFT JOIN (

        SELECT
            sr2.return_id,
            ri2.product_id,
            MAX(si.unit_cost) AS unit_cost

        FROM return_items ri2

        INNER JOIN sales_returns sr2
            ON ri2.return_id = sr2.return_id

        INNER JOIN sale_items si
            ON si.sale_id = sr2.sale_id
            AND si.product_id = ri2.product_id

        GROUP BY sr2.return_id, ri2.product_id

    ) costs

        ON costs.return_id = ri.return_id
        AND costs.product_id = ri.product_id

    WHERE 1=1
    $sales_branch_condition
";

$return_profit_result = reportQuery(
    $conn,
    $return_profit_sql,
    $sales_types,
    $sales_params
);

$return_profit = $return_profit_result->fetch_assoc();

// Deduct returned product profit
$profit["total_profit"] -= $return_profit["total_return_profit"];
$profit["daily_profit"] -= $return_profit["daily_return_profit"];
$profit["weekly_profit"] -= $return_profit["weekly_return_profit"];
$profit["monthly_profit"] -= $return_profit["monthly_return_profit"];

// Get business expenses
$expense_branch_condition = "";
$expense_types = "";
$expense_params = [];

if (!$is_admin) {

    $expense_branch_condition = " AND e.branch_id = ? ";

    $expense_types = "i";
    $expense_params[] = $branch_id;

}

$expense_sql = "
    SELECT

        COALESCE(SUM(e.amount), 0) AS total_expenses,

        COALESCE(SUM(
            CASE WHEN DATE(e.expense_date) = CURDATE()
            THEN e.amount ELSE 0 END
        ), 0) AS daily_expenses,

        COALESCE(SUM(
            CASE WHEN YEARWEEK(e.expense_date, 1) = YEARWEEK(CURDATE(), 1)
            THEN e.amount ELSE 0 END
        ), 0) AS weekly_expenses,

        COALESCE(SUM(
            CASE WHEN YEAR(e.expense_date) = YEAR(CURDATE())
            AND MONTH(e.expense_date) = MONTH(CURDATE())
            THEN e.amount ELSE 0 END
        ), 0) AS monthly_expenses

    FROM expenses e

    WHERE 1=1
    $expense_branch_condition
";

$expense_result = reportQuery(
    $conn,
    $expense_sql,
    $expense_types,
    $expense_params
);

$expenses = $expense_result->fetch_assoc();

// Calculate net profit
$net_profit = $profit["total_profit"] - $expenses["total_expenses"];

$daily_net_profit =
    $profit["daily_profit"] - $expenses["daily_expenses"];

$weekly_net_profit =
    $profit["weekly_profit"] - $expenses["weekly_expenses"];

$monthly_net_profit =
    $profit["monthly_profit"] - $expenses["monthly_expenses"];

// Get products sold
$sold_quantity_sql = "
    SELECT COALESCE(SUM(si.quantity), 0) AS total_quantity
    FROM sale_items si
    INNER JOIN sales s ON si.sale_id = s.sale_id
    WHERE 1=1
    $sales_branch_condition
";

$sold_quantity_result = reportQuery(
    $conn,
    $sold_quantity_sql,
    $sales_types,
    $sales_params
);

$sold_quantity = (int)$sold_quantity_result
    ->fetch_assoc()["total_quantity"];

// Get returned quantities
$returned_quantity_sql = "
    SELECT COALESCE(SUM(ri.quantity), 0) AS total_quantity
    FROM return_items ri
    INNER JOIN sales_returns sr
        ON ri.return_id = sr.return_id
    INNER JOIN sales s
        ON sr.sale_id = s.sale_id
    WHERE 1=1
    $sales_branch_condition
";

$returned_quantity_result = reportQuery(
    $conn,
    $returned_quantity_sql,
    $sales_types,
    $sales_params
);

$returned_quantity = (int)$returned_quantity_result
    ->fetch_assoc()["total_quantity"];

$total_products_sold = $sold_quantity - $returned_quantity;

// Get best-selling products after returns
$best_sellers_sql = "

    SELECT
        p.product_name,

        SUM(si.quantity) - COALESCE(r.returned_quantity, 0)
        AS quantity_sold,

        SUM(si.subtotal) - COALESCE(r.refunded_revenue, 0)
        AS total_revenue,

        SUM(
            CASE WHEN si.unit_cost > 0
            THEN (si.unit_price - si.unit_cost) * si.quantity
            ELSE 0 END
        ) - COALESCE(r.returned_profit, 0)
        AS total_profit

    FROM sale_items si

    INNER JOIN sales s
        ON si.sale_id = s.sale_id

    INNER JOIN products p
        ON si.product_id = p.product_id

    LEFT JOIN (

        SELECT
            ri.product_id,

            SUM(ri.quantity) AS returned_quantity,

            SUM(ri.subtotal) AS refunded_revenue,

            SUM(
                CASE WHEN costs.unit_cost > 0
                THEN (ri.unit_price - costs.unit_cost) * ri.quantity
                ELSE 0 END
            ) AS returned_profit

        FROM return_items ri

        INNER JOIN sales_returns sr
            ON ri.return_id = sr.return_id

        INNER JOIN sales return_sales
            ON sr.sale_id = return_sales.sale_id

        LEFT JOIN (

            SELECT
                sr2.return_id,
                ri2.product_id,
                MAX(si2.unit_cost) AS unit_cost

            FROM return_items ri2

            INNER JOIN sales_returns sr2
                ON ri2.return_id = sr2.return_id

            INNER JOIN sale_items si2
                ON si2.sale_id = sr2.sale_id
                AND si2.product_id = ri2.product_id

            GROUP BY sr2.return_id, ri2.product_id

        ) costs

            ON costs.return_id = ri.return_id
            AND costs.product_id = ri.product_id

        WHERE 1=1
";

$best_types = "";
$best_params = [];

if (!$is_admin) {
    $best_sellers_sql .= " AND return_sales.branch_id = ? ";
    $best_types .= "i";
    $best_params[] = $branch_id;
}

$best_sellers_sql .= "

        GROUP BY ri.product_id

    ) r

        ON r.product_id = si.product_id

    WHERE 1=1
";

if (!$is_admin) {
    $best_sellers_sql .= " AND s.branch_id = ? ";
    $best_types .= "i";
    $best_params[] = $branch_id;
}

$best_sellers_sql .= "

    GROUP BY
        p.product_id,
        p.product_name,
        r.returned_quantity,
        r.refunded_revenue,
        r.returned_profit

    ORDER BY quantity_sold DESC

    LIMIT 10
";

$best_sellers = reportQuery(
    $conn,
    $best_sellers_sql,
    $best_types,
    $best_params
);

// Get search filters
$search_date = trim($_GET["search_date"] ?? "");
$payment_filter = $_GET["payment_method"] ?? "";

// Validate date filter
if (
    $search_date !== "" &&
    !preg_match('/^\d{4}-\d{2}-\d{2}$/', $search_date)
) {
    $search_date = "";
}

// Validate payment filter
if (!in_array(
    $payment_filter,
    ["", "cash", "mobile_money", "card"],
    true
)) {
    $payment_filter = "";
}

// Build completed sales query
$sql = "
    SELECT

        sales.sale_id,

        COALESCE(
            NULLIF(users.full_name, ''),
            users.username
        ) AS cashier_name,

        branches.branch_name,

        sales.sale_date,
        sales.total_amount,

        COALESCE(refunds.total_refunded, 0) AS total_refunded,

        payments.payment_method

    FROM sales

    LEFT JOIN users
        ON sales.user_id = users.user_id

    LEFT JOIN branches
        ON sales.branch_id = branches.branch_id

    LEFT JOIN payments
        ON sales.sale_id = payments.sale_id

    LEFT JOIN (

        SELECT
            sale_id,
            SUM(total_refund) AS total_refunded

        FROM sales_returns

        GROUP BY sale_id

    ) refunds

        ON refunds.sale_id = sales.sale_id

    WHERE 1=1
";

$types = "";
$params = [];

// Branch restriction
if (!$is_admin) {

    $sql .= " AND sales.branch_id = ? ";

    $types .= "i";
    $params[] = $branch_id;

}

// Date filter
if ($search_date !== "") {

    $sql .= " AND DATE(sales.sale_date) = ? ";

    $types .= "s";
    $params[] = $search_date;

}

// Payment filter
if ($payment_filter !== "") {

    $sql .= " AND payments.payment_method = ? ";

    $types .= "s";
    $params[] = $payment_filter;

}

$sql .= " ORDER BY sales.sale_id DESC ";

$stmt_result = reportQuery(
    $conn,
    $sql,
    $types,
    $params
);

// Branch display
$report_title = $is_admin
    ? "All Branches"
    : $branch_name;

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>SmartPOS - Business Reports</title>

    <style>

        body {
            font-family: Arial, sans-serif;
            background: #f2f4f7;
            margin: 0;
            padding: 20px;
        }

        .container {
            width: 90%;
            max-width: 1200px;
            margin: 20px auto;
        }

        h1, h2 {
            color: #17365d;
        }

        .summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 20px;
            margin: 25px 0;
        }

        .box {
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 0 8px #ccc;
        }

        .box h3 {
            color: #17365d;
            margin-top: 0;
        }

        .box p {
            font-size: 23px;
            font-weight: bold;
        }

        .section {
            background: white;
            padding: 20px;
            margin: 25px 0;
            border-radius: 8px;
            box-shadow: 0 0 8px #ccc;
        }

        .filter-box {
            background: white;
            padding: 20px;
            border-radius: 8px;
        }

        input, select, button {
            padding: 10px;
            margin: 5px;
        }

        button {
            background: #17365d;
            color: white;
            border: none;
            cursor: pointer;
            border-radius: 4px;
        }

        a {
            color: #17365d;
        }

        table {
            width: 100%;
            background: white;
            border-collapse: collapse;
            margin: 15px 0;
        }

        th, td {
            padding: 12px;
            text-align: left;
            border: 1px solid #ddd;
        }

        th {
            background: #17365d;
            color: white;
        }

        .sale {
            background: white;
            padding: 20px;
            margin: 20px 0;
            border-radius: 8px;
            box-shadow: 0 0 8px #ccc;
        }

        .clear {
            margin-left: 10px;
        }

        .notice {
            background: #fff3cd;
            border: 1px solid #ffe69c;
            padding: 12px;
            border-radius: 5px;
            margin: 15px 0;
        }

        .net-profit {
            border-left: 5px solid #198754;
        }

        @media(max-width: 700px) {

            .container {
                width: 100%;
            }

            table {
                font-size: 12px;
            }

            th, td {
                padding: 6px;
            }

        }

    </style>

</head>

<body>

<div class="container">

    <h1>SmartPOS - Business Reports</h1>

    <p>
        Welcome,
        <?php echo htmlspecialchars($_SESSION["username"]); ?>
    </p>

    <p>
        <strong>Reporting scope:</strong>
        <?php echo htmlspecialchars($report_title); ?>
    </p>

    <a href="dashboard.php">Back to Dashboard</a>

    <hr>

    <h2>Business Performance Overview</h2>

    <div class="summary">

        <div class="box">
            <h3>Total Sales</h3>
            <p><?php echo (int)$summary["total_sales"]; ?></p>
        </div>

        <div class="box">
            <h3>Total Revenue After Refunds</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($summary["total_revenue"], 2);
                ?>
            </p>
        </div>

        <div class="box">
            <h3>Today's Revenue After Refunds</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($summary["daily_revenue"], 2);
                ?>
            </p>
        </div>

        <div class="box">
            <h3>This Week's Revenue After Refunds</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($summary["weekly_revenue"], 2);
                ?>
            </p>
        </div>

        <div class="box">
            <h3>This Month's Revenue After Refunds</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($summary["monthly_revenue"], 2);
                ?>
            </p>
        </div>

        <div class="box">
            <h3>Total Products Sold After Returns</h3>
            <p><?php echo $total_products_sold; ?></p>
        </div>

        <div class="box">
            <h3>Total Refunds</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($refunds["total_refunds"], 2);
                ?>
            </p>
        </div>

    </div>

    <h2>Gross Profit Overview</h2>

    <div class="summary">

        <div class="box">
            <h3>Total Gross Profit After Returns</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($profit["total_profit"], 2);
                ?>
            </p>
        </div>

        <div class="box">
            <h3>Today's Gross Profit</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($profit["daily_profit"], 2);
                ?>
            </p>
        </div>

        <div class="box">
            <h3>This Week's Gross Profit</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($profit["weekly_profit"], 2);
                ?>
            </p>
        </div>

        <div class="box">
            <h3>This Month's Gross Profit</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($profit["monthly_profit"], 2);
                ?>
            </p>
        </div>

    </div>

    <h2>Business Expenses</h2>

    <div class="summary">

        <div class="box">
            <h3>Total Expenses</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($expenses["total_expenses"], 2);
                ?>
            </p>
        </div>

        <div class="box">
            <h3>Today's Expenses</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($expenses["daily_expenses"], 2);
                ?>
            </p>
        </div>

        <div class="box">
            <h3>This Week's Expenses</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($expenses["weekly_expenses"], 2);
                ?>
            </p>
        </div>

        <div class="box">
            <h3>This Month's Expenses</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($expenses["monthly_expenses"], 2);
                ?>
            </p>
        </div>

    </div>

    <h2>Net Profit Overview</h2>

    <div class="summary">

        <div class="box net-profit">
            <h3>Total Net Profit After Returns</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($net_profit, 2);
                ?>
            </p>
        </div>

        <div class="box net-profit">
            <h3>Today's Net Profit</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($daily_net_profit, 2);
                ?>
            </p>
        </div>

        <div class="box net-profit">
            <h3>This Week's Net Profit</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($weekly_net_profit, 2);
                ?>
            </p>
        </div>

        <div class="box net-profit">
            <h3>This Month's Net Profit</h3>
            <p>
                <?php
                echo htmlspecialchars($currency) . " " .
                number_format($monthly_net_profit, 2);
                ?>
            </p>
        </div>

    </div>

    <div class="notice">

        <strong>How profit is calculated:</strong>

        <br><br>

        Revenue After Refunds = Total Sales - Customer Refunds.

        <br>

        Gross Profit = Original Gross Profit - Profit on Returned Products.

        <br>

        Net Profit = Gross Profit After Returns - Business Expenses.

        <br><br>

        Returned products are deducted from sales and profit
        calculations using their original recorded cost prices.

        Older sales without recorded cost prices are excluded
        from gross profit calculations.

    </div>

    <div class="section">

        <h2>Top 10 Best-Selling Products</h2>

        <table>

            <tr>
                <th>Product</th>
                <th>Quantity Sold</th>
                <th>Sales Revenue After Returns</th>
                <th>Profit After Returns</th>
            </tr>

            <?php if ($best_sellers && $best_sellers->num_rows > 0) { ?>

                <?php while ($product = $best_sellers->fetch_assoc()) { ?>

                    <tr>

                        <td>
                            <?php echo htmlspecialchars($product["product_name"]); ?>
                        </td>

                        <td>
                            <?php echo (int)$product["quantity_sold"]; ?>
                        </td>

                        <td>
                            <?php
                            echo htmlspecialchars($currency) . " " .
                            number_format($product["total_revenue"], 2);
                            ?>
                        </td>

                        <td>
                            <?php
                            echo htmlspecialchars($currency) . " " .
                            number_format($product["total_profit"], 2);
                            ?>
                        </td>

                    </tr>

                <?php } ?>

            <?php } else { ?>

                <tr>
                    <td colspan="4">No product sales recorded yet.</td>
                </tr>

            <?php } ?>

        </table>

    </div>

    <div class="section">

        <h2>Search and Filter Sales</h2>

        <div class="filter-box">

            <form method="GET" action="reports.php">

                <label>Search by Date:</label>

                <input
                    type="date"
                    name="search_date"
                    value="<?php echo htmlspecialchars($search_date); ?>"
                >

                <label>Payment Method:</label>

                <select name="payment_method">

                    <option value="">All Payment Methods</option>

                    <option value="cash"
                        <?php if ($payment_filter === "cash") echo "selected"; ?>>
                        Cash
                    </option>

                    <option value="mobile_money"
                        <?php if ($payment_filter === "mobile_money") echo "selected"; ?>>
                        Mobile Money
                    </option>

                    <option value="card"
                        <?php if ($payment_filter === "card") echo "selected"; ?>>
                        Card
                    </option>

                </select>

                <button type="submit">Search</button>

                <a class="clear" href="reports.php">Clear Filters</a>

            </form>

        </div>

    </div>

    <div class="section">

        <h2>Completed Sales</h2>

        <?php if ($stmt_result->num_rows > 0) { ?>

            <?php while ($sale = $stmt_result->fetch_assoc()) { ?>

                <div class="sale">

                    <h3>Sale ID: <?php echo (int)$sale["sale_id"]; ?></h3>

                    <p>

                        <strong>Branch:</strong>
                        <?php echo htmlspecialchars($sale["branch_name"] ?? "Unknown"); ?>

                        <br>

                        <strong>Cashier:</strong>
                        <?php echo htmlspecialchars($sale["cashier_name"] ?? "Unknown"); ?>

                        <br>

                        <strong>Date:</strong>
                        <?php echo htmlspecialchars($sale["sale_date"]); ?>

                        <br>

                        <strong>Original Sale Amount:</strong>
                        <?php
                        echo htmlspecialchars($currency) . " " .
                        number_format($sale["total_amount"], 2);
                        ?>

                        <br>

                        <strong>Refunded Amount:</strong>
                        <?php
                        echo htmlspecialchars($currency) . " " .
                        number_format($sale["total_refunded"], 2);
                        ?>

                        <br>

                        <strong>Net Sale Amount:</strong>
                        <?php
                        echo htmlspecialchars($currency) . " " .
                        number_format(
                            $sale["total_amount"] - $sale["total_refunded"],
                            2
                        );
                        ?>

                        <br>

                        <strong>Payment Method:</strong>
                        <?php echo htmlspecialchars($sale["payment_method"] ?? "Unknown"); ?>

                    </p>

                    <table>

                        <tr>
                            <th>Product</th>
                            <th>Quantity Sold</th>
                            <th>Quantity Returned</th>
                            <th>Unit Price</th>
                            <th>Cost Price</th>
                            <th>Subtotal</th>
                            <th>Remaining Profit</th>
                        </tr>

                        <?php

                        $sale_id = (int)$sale["sale_id"];

                        $items_stmt = $conn->prepare(
                            "SELECT

                                p.product_name,
                                si.product_id,
                                si.quantity,
                                si.unit_price,
                                si.unit_cost,
                                si.subtotal,

                                COALESCE((

                                    SELECT SUM(ri.quantity)

                                    FROM return_items ri

                                    INNER JOIN sales_returns sr
                                        ON ri.return_id = sr.return_id

                                    WHERE sr.sale_id = si.sale_id
                                    AND ri.product_id = si.product_id

                                ), 0) AS returned_quantity

                             FROM sale_items si

                             INNER JOIN products p
                                ON si.product_id = p.product_id

                             WHERE si.sale_id = ?"
                        );

                        $items_stmt->bind_param("i", $sale_id);
                        $items_stmt->execute();

                        $items_result = $items_stmt->get_result();

                        while ($item = $items_result->fetch_assoc()) {

                            $remaining_quantity =
                                (int)$item["quantity"] -
                                (int)$item["returned_quantity"];

                            $item_profit = 0;

                            if ($item["unit_cost"] > 0) {

                                $item_profit =
                                    (
                                        $item["unit_price"] -
                                        $item["unit_cost"]
                                    ) * $remaining_quantity;

                            }

                        ?>

                            <tr>

                                <td>
                                    <?php echo htmlspecialchars($item["product_name"]); ?>
                                </td>

                                <td>
                                    <?php echo (int)$item["quantity"]; ?>
                                </td>

                                <td>
                                    <?php echo (int)$item["returned_quantity"]; ?>
                                </td>

                                <td>
                                    <?php
                                    echo htmlspecialchars($currency) . " " .
                                    number_format($item["unit_price"], 2);
                                    ?>
                                </td>

                                <td>
                                    <?php
                                    echo htmlspecialchars($currency) . " " .
                                    number_format($item["unit_cost"], 2);
                                    ?>
                                </td>

                                <td>
                                    <?php
                                    echo htmlspecialchars($currency) . " " .
                                    number_format($item["subtotal"], 2);
                                    ?>
                                </td>

                                <td>

                                    <?php
                                    if ($item["unit_cost"] > 0) {

                                        echo htmlspecialchars($currency) . " " .
                                             number_format($item_profit, 2);

                                    } else {

                                        echo "Not recorded";

                                    }
                                    ?>

                                </td>

                            </tr>

                        <?php } ?>

                        <?php $items_stmt->close(); ?>

                    </table>

                </div>

            <?php } ?>

        <?php } else { ?>

            <p>No sales found matching your search.</p>

        <?php } ?>

    </div>

    <p style="text-align:center;">
        &copy; <?php echo date("Y"); ?> SmartPOS. All Rights Reserved.
    </p>

</div>

</body>
</html>

<?php
$conn->close();
?>