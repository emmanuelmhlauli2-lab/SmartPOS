```php
<?php

ini_set("display_errors", 1);
ini_set("display_startup_errors", 1);
error_reporting(E_ALL);

require_once __DIR__ . "/auth_check.php";
require_once __DIR__ . "/db_connect.php";

// User roles
$is_admin = ($_SESSION["role"] === "admin");
$is_branch_manager = ($_SESSION["role"] === "branch_manager");

$branch_id = $_SESSION["branch_id"] ?? null;
$branch_name = $_SESSION["branch_name"] ?? "";

// Branch users must have an assigned branch
if (!$is_admin && empty($branch_id)) {
    session_destroy();
    header("Location: index.php");
    exit();
}

// Get business settings
$business_result = $conn->query(
    "SELECT * FROM business_settings LIMIT 1"
);

$business = $business_result
    ? $business_result->fetch_assoc()
    : null;

$business_name = $business["business_name"] ?? "SmartPOS";
$business_logo = $business["logo"] ?? "";
$currency = $business["currency"] ?? "USD";

// Get sales statistics
if ($is_admin) {

    $sales_result = $conn->query(
        "SELECT COUNT(*) AS total_sales,
                COALESCE(SUM(total_amount), 0) AS total_revenue
         FROM sales"
    );

} else {

    $stmt = $conn->prepare(
        "SELECT COUNT(*) AS total_sales,
                COALESCE(SUM(total_amount), 0) AS total_revenue
         FROM sales
         WHERE branch_id = ?"
    );

    $stmt->bind_param("i", $branch_id);
    $stmt->execute();

    $sales_result = $stmt->get_result();
}

$sales_data = $sales_result->fetch_assoc();

$total_sales = $sales_data["total_sales"] ?? 0;
$total_revenue = $sales_data["total_revenue"] ?? 0;

// Count products
if ($is_admin) {

    $product_result = $conn->query(
        "SELECT COUNT(*) AS total_products FROM products"
    );

} else {

    $stmt = $conn->prepare(
        "SELECT COUNT(*) AS total_products
         FROM branch_stock
         WHERE branch_id = ?"
    );

    $stmt->bind_param("i", $branch_id);
    $stmt->execute();

    $product_result = $stmt->get_result();
}

$product_data = $product_result->fetch_assoc();
$total_products = $product_data["total_products"] ?? 0;

// Count low-stock products
if ($is_admin) {

    $stock_result = $conn->query(
        "SELECT COUNT(*) AS low_stock
         FROM branch_stock
         WHERE quantity <= 5"
    );

} else {

    $stmt = $conn->prepare(
        "SELECT COUNT(*) AS low_stock
         FROM branch_stock
         WHERE branch_id = ?
         AND quantity <= 5"
    );

    $stmt->bind_param("i", $branch_id);
    $stmt->execute();

    $stock_result = $stmt->get_result();
}

$stock_data = $stock_result->fetch_assoc();
$low_stock = $stock_data["low_stock"] ?? 0;

// Get products needing restocking
if ($is_admin) {

    $low_stock_products = $conn->query(
        "SELECT
            CONCAT(p.product_name, ' (', b.branch_name, ')') AS product_name,
            bs.quantity
         FROM branch_stock bs
         INNER JOIN products p
            ON bs.product_id = p.product_id
         INNER JOIN branches b
            ON bs.branch_id = b.branch_id
         WHERE bs.quantity <= 5
         ORDER BY bs.quantity ASC"
    );

} else {

    $stmt = $conn->prepare(
        "SELECT
            p.product_name,
            bs.quantity
         FROM branch_stock bs
         INNER JOIN products p
            ON bs.product_id = p.product_id
         WHERE bs.branch_id = ?
         AND bs.quantity <= 5
         ORDER BY bs.quantity ASC"
    );

    $stmt->bind_param("i", $branch_id);
    $stmt->execute();

    $low_stock_products = $stmt->get_result();
}

?>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title><?php echo htmlspecialchars($business_name); ?> - Dashboard</title>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            font-family: Arial, sans-serif;
            background: #f4f6fa;
            margin: 0;
            color: #263238;
        }

        .header {
            background: #17365d;
            color: white;
            padding: 22px 5%;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
        }

        .brand {
            display: flex;
            align-items: center;
            gap: 15px;
        }

        .brand img {
            width: 60px;
            height: 60px;
            object-fit: contain;
            background: white;
            border-radius: 8px;
            padding: 5px;
        }

        .brand h1 {
            margin: 0;
            font-size: 25px;
        }

        .brand p {
            margin: 5px 0 0;
            color: #dce6f2;
        }

        .header-right {
            text-align: right;
        }

        .logout {
            display: inline-block;
            background: #dc3545;
            color: white;
            padding: 10px 18px;
            text-decoration: none;
            border-radius: 6px;
            margin-top: 8px;
        }

        .container {
            width: 90%;
            max-width: 1200px;
            margin: 30px auto;
        }

        .welcome {
            margin-bottom: 25px;
        }

        .welcome h2,
        .section-title {
            color: #17365d;
        }

        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 20px;
            margin-bottom: 35px;
        }

        .stat-card,
        .card,
        .low-stock-section {
            background: white;
            padding: 23px;
            border-radius: 10px;
            box-shadow: 0 3px 12px rgba(0,0,0,0.06);
        }

        .stat-card {
            border-left: 5px solid #17365d;
        }

        .stat-card h3 {
            color: #667085;
            font-size: 14px;
        }

        .number {
            font-size: 27px;
            font-weight: bold;
            color: #17365d;
        }

        .low-stock {
            border-left-color: #e09b25;
        }

        .low-stock .number,
        .stock-warning {
            color: #d18a16;
        }

        .low-stock-section {
            margin: 35px 0;
        }

        .stock-table {
            width: 100%;
            border-collapse: collapse;
        }

        .stock-table th,
        .stock-table td {
            padding: 13px;
            text-align: left;
            border-bottom: 1px solid #eee;
        }

        .stock-table th {
            background: #f4f6fa;
        }

        .stock-warning {
            font-weight: bold;
        }

        .no-stock-alert {
            color: #198754;
            font-weight: bold;
        }

        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 20px;
        }

        .card h3 {
            color: #17365d;
        }

        .card p {
            color: #667085;
            min-height: 38px;
        }

        .card a {
            display: inline-block;
            background: #17365d;
            color: white;
            padding: 10px 15px;
            border-radius: 5px;
            text-decoration: none;
        }

        .card a:hover {
            background: #24558b;
        }

        .footer {
            text-align: center;
            padding: 25px;
            color: #777;
            margin-top: 40px;
        }

        @media (max-width: 600px) {
            .header {
                align-items: flex-start;
            }

            .header-right {
                text-align: left;
            }

            .stock-table {
                font-size: 13px;
            }
        }
    </style>

</head>

<body>

<div class="header">

    <div class="brand">

        <?php
        if (!empty($business_logo) &&
            file_exists(__DIR__ . "/" . $business_logo)) {
        ?>

            <img src="<?php echo htmlspecialchars($business_logo); ?>"
                 alt="Business Logo">

        <?php } ?>

        <div>

            <h1><?php echo htmlspecialchars($business_name); ?></h1>

            <p>Point of Sale Management System</p>

            <?php if ($is_admin): ?>

                <p>Main Owner - All Branches</p>

            <?php else: ?>

                <p>
                    Branch:
                    <?php echo htmlspecialchars($branch_name ?: "Branch " . $branch_id); ?>
                </p>

            <?php endif; ?>

        </div>

    </div>

    <div class="header-right">

        Welcome, <?php echo htmlspecialchars($_SESSION["username"]); ?>!

        <br>

        <a class="logout" href="logout.php">Logout</a>

    </div>

</div>


<div class="container">

    <div class="welcome">

        <h2>Dashboard Overview</h2>

        <?php if ($is_admin): ?>

            <p>Monitor your business activities across all branches.</p>

        <?php else: ?>

            <p>Monitor your branch activities and manage your store.</p>

        <?php endif; ?>

    </div>


    <!-- Dashboard Statistics -->

    <div class="stats">

        <div class="stat-card">

            <h3>Total Sales</h3>

            <div class="number">
                <?php echo (int)$total_sales; ?>
            </div>

        </div>

        <div class="stat-card">

            <h3>Total Revenue</h3>

            <div class="number">
                <?php
                echo htmlspecialchars($currency) . " " .
                     number_format((float)$total_revenue, 2);
                ?>
            </div>

        </div>

        <div class="stat-card">

            <h3>Total Products</h3>

            <div class="number">
                <?php echo (int)$total_products; ?>
            </div>

        </div>

        <div class="stat-card low-stock">

            <h3>Low Stock Products</h3>

            <div class="number">
                <?php echo (int)$low_stock; ?>
            </div>

            <small>Products with 5 or fewer items</small>

        </div>

    </div>


    <!-- Low Stock Alerts -->

    <div class="low-stock-section">

        <h2>Low Stock Alerts</h2>

        <?php if ($low_stock_products && $low_stock_products->num_rows > 0): ?>

            <p>The following products need restocking:</p>

            <table class="stock-table">

                <tr>
                    <th>Product Name</th>
                    <th>Remaining Quantity</th>
                    <th>Status</th>
                </tr>

                <?php while ($product = $low_stock_products->fetch_assoc()): ?>

                    <tr>

                        <td>
                            <?php echo htmlspecialchars($product["product_name"]); ?>
                        </td>

                        <td>
                            <?php echo (int)$product["quantity"]; ?>
                        </td>

                        <td class="stock-warning">
                            Restock Required
                        </td>

                    </tr>

                <?php endwhile; ?>

            </table>

        <?php else: ?>

            <p class="no-stock-alert">
                All products have sufficient stock.
            </p>

        <?php endif; ?>

    </div>


    <!-- System Management -->

    <h2 class="section-title">System Management</h2>

    <div class="cards">

        <!-- Available to all users -->

        <div class="card">
            <h3>Products</h3>
            <p>Add, update and manage store products.</p>
            <a href="products.php">Manage Products</a>
        </div>

        <div class="card">
            <h3>Point of Sale</h3>
            <p>Process customer purchases and payments.</p>
            <a href="sales.php">Open POS</a>
        </div>

        <div class="card">
            <h3>Sales Returns</h3>
            <p>Process customer returns, refunds and restore product stock.</p>
            <a href="returns.php">Manage Returns</a>
        </div>

        <div class="card">
            <h3>Sales History</h3>
            <p>View completed sales and payment records.</p>
            <a href="reports.php">View Reports</a>
        </div>


        <!-- Main Owner only -->

        <?php if ($is_admin): ?>

        <div class="card">
            <h3>Categories</h3>
            <p>Organise products into different categories.</p>
            <a href="categories.php">Manage Categories</a>
        </div>

        <div class="card">
            <h3>User Management</h3>
            <p>Create and manage cashier and branch manager accounts.</p>
            <a href="users.php">Manage Users</a>
        </div>

        <div class="card">
            <h3>Business Settings</h3>
            <p>Update business details, currency and logo.</p>
            <a href="business_settings.php">Manage Settings</a>
        </div>

        <div class="card">
            <h3>Stock History</h3>
            <p>View previous stock adjustments and who performed them.</p>
            <a href="stock_history.php">View Stock History</a>
        </div>

        <div class="card">
            <h3>Supplier Management</h3>
            <p>Register and manage your suppliers.</p>
            <a href="suppliers.php">Manage Suppliers</a>
        </div>

        <div class="card">
            <h3>Activity Logs</h3>
            <p>Monitor administrator and employee activities.</p>
            <a href="activity_logs.php">View Activity Logs</a>
        </div>

        <?php endif; ?>


        <!-- Main Owner and Branch Manager -->

        <?php if ($is_admin || $is_branch_manager): ?>

        <div class="card">
            <h3>Returns History</h3>
            <p>View processed returns, refunded amounts and returned products.</p>
            <a href="returns_history.php">View Returns History</a>
        </div>

        <div class="card">
            <h3>Stock Adjustments</h3>
            <p>Add, remove and correct stock quantities.</p>
            <a href="stock_adjustments.php">Manage Stock</a>
        </div>

        <div class="card">
            <h3>Expense Management</h3>
            <p>Record and manage business expenses.</p>
            <a href="expenses.php">Manage Expenses</a>
        </div>

        <?php endif; ?>

    </div>

</div>


<div class="footer">

    &copy; 2026 <?php echo htmlspecialchars($business_name); ?>. All Rights Reserved.

</div>


<?php
$conn->close();
?>

</body>
</html>
```