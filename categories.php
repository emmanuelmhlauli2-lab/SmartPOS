<?php

// ==========================================
// SMARTPOS CATEGORY MANAGEMENT SECURITY
// ==========================================

require_once __DIR__ . "/auth_check.php";

// Administrators only
if (($_SESSION["role"] ?? "") !== "admin") {
    http_response_code(403);
    exit("Access denied. Administrators only.");
}


// ==========================================
// INITIAL SETTINGS
// ==========================================

$message = "";
$message_type = "success";

// Generate CSRF token
if (
    empty($_SESSION["csrf_token"]) ||
    !is_string($_SESSION["csrf_token"])
) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}


// ==========================================
// GET BUSINESS NAME
// ==========================================

$business_name = "SmartPOS";

$settings = $conn->query(
    "SELECT business_name
     FROM business_settings
     LIMIT 1"
);

if ($settings && $settings->num_rows > 0) {
    $business = $settings->fetch_assoc();
    $business_name = $business["business_name"];
}


// ==========================================
// PROCESS CATEGORY REQUESTS
// ==========================================

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $submitted_token = $_POST["csrf_token"] ?? "";

    // Verify CSRF token
    if (
        !is_string($submitted_token) ||
        !hash_equals($_SESSION["csrf_token"], $submitted_token)
    ) {

        http_response_code(403);
        exit("Security verification failed. Please reload the page.");

    }


    // ======================================
    // ADD CATEGORY
    // ======================================

    if (isset($_POST["add_category"])) {

        $category_name = trim(
            $_POST["category_name"] ?? ""
        );

        if (
            $category_name === "" ||
            strlen($category_name) > 100
        ) {

            $_SESSION["category_message"] =
                "Please enter a category name of up to 100 characters.";

            $_SESSION["category_message_type"] = "error";

        } else {

            try {

                // Check for duplicate category
                $check = $conn->prepare(
                    "SELECT category_id
                     FROM categories
                     WHERE category_name = ?
                     LIMIT 1"
                );

                $check->bind_param("s", $category_name);
                $check->execute();

                $existing = $check->get_result();

                $duplicate = ($existing->num_rows > 0);

                $check->close();

                if ($duplicate) {

                    $_SESSION["category_message"] =
                        "This category already exists.";

                    $_SESSION["category_message_type"] = "error";

                } else {

                    // Insert new category
                    $stmt = $conn->prepare(
                        "INSERT INTO categories
                        (category_name)
                        VALUES (?)"
                    );

                    $stmt->bind_param(
                        "s",
                        $category_name
                    );

                    $stmt->execute();

                    $stmt->close();

                    // Record activity
                    require_once __DIR__ . "/activity_log.php";

                    logActivity(
                        $conn,
                        "Category Added",
                        "New category created: " . $category_name
                    );

                    $_SESSION["category_message"] =
                        "Category added successfully!";

                    $_SESSION["category_message_type"] = "success";

                }

            } catch (Throwable $e) {

                error_log(
                    "SmartPOS category creation error: " .
                    $e->getMessage()
                );

                $_SESSION["category_message"] =
                    "Unable to add category. Please try again.";

                $_SESSION["category_message_type"] = "error";

            }

        }

    }


    // ======================================
    // DELETE CATEGORY
    // ======================================

    elseif (isset($_POST["delete_category"])) {

        $category_id = filter_var(
            $_POST["category_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        if (
            $category_id === false ||
            $category_id <= 0
        ) {

            $_SESSION["category_message"] =
                "Invalid category selected.";

            $_SESSION["category_message_type"] = "error";

        } else {

            try {

                // Retrieve category name before deletion
                $check = $conn->prepare(
                    "SELECT category_name
                     FROM categories
                     WHERE category_id = ?
                     LIMIT 1"
                );

                $check->bind_param(
                    "i",
                    $category_id
                );

                $check->execute();

                $category_result = $check->get_result();

                $category = $category_result->fetch_assoc();

                $check->close();

                if (!$category) {

                    $_SESSION["category_message"] =
                        "The selected category does not exist.";

                    $_SESSION["category_message_type"] = "error";

                } else {

                    // Delete category
                    $stmt = $conn->prepare(
                        "DELETE FROM categories
                         WHERE category_id = ?"
                    );

                    $stmt->bind_param(
                        "i",
                        $category_id
                    );

                    $stmt->execute();

                    $deleted = ($stmt->affected_rows === 1);

                    $stmt->close();

                    if ($deleted) {

                        // Record activity
                        require_once __DIR__ . "/activity_log.php";

                        logActivity(
                            $conn,
                            "Category Deleted",
                            "Category deleted: " .
                            $category["category_name"]
                        );

                        $_SESSION["category_message"] =
                            "Category deleted successfully!";

                        $_SESSION["category_message_type"] = "success";

                    } else {

                        $_SESSION["category_message"] =
                            "Category could not be deleted.";

                        $_SESSION["category_message_type"] = "error";

                    }

                }

            } catch (Throwable $e) {

                error_log(
                    "SmartPOS category deletion error: " .
                    $e->getMessage()
                );

                $_SESSION["category_message"] =
                    "Cannot delete this category because products may be using it.";

                $_SESSION["category_message_type"] = "error";

            }

        }

    }

    else {

        http_response_code(400);
        exit("Invalid category request.");

    }


    // Rotate CSRF token after processing
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

    // Redirect to prevent duplicate form submissions
    header("Location: categories.php");
    exit();

}


// ==========================================
// DISPLAY ONE-TIME MESSAGE
// ==========================================

if (isset($_SESSION["category_message"])) {

    $message = $_SESSION["category_message"];

    $message_type = $_SESSION["category_message_type"] ?? "success";

    unset($_SESSION["category_message"]);
    unset($_SESSION["category_message_type"]);

}


// ==========================================
// GET CATEGORIES
// ==========================================

$result = $conn->query(
    "SELECT category_id, category_name
     FROM categories
     ORDER BY category_id DESC"
);

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>
        Category Management - <?php
        echo htmlspecialchars(
            $business_name,
            ENT_QUOTES,
            "UTF-8"
        );
        ?>
    </title>

    <style>

        * {
            box-sizing: border-box;
        }

        body {
            font-family: Arial, sans-serif;
            background: #f2f4f7;
            margin: 0;
        }

        header {
            background: #17365d;
            color: white;
            padding: 20px;
            text-align: center;
        }

        .container {
            width: 85%;
            max-width: 1000px;
            margin: 30px auto;
            background: white;
            padding: 25px;
            border-radius: 8px;
        }

        input {
            padding: 12px;
            margin: 8px 0;
            width: 100%;
            max-width: 400px;
            border: 1px solid #ccc;
            border-radius: 5px;
        }

        button {
            background: #17365d;
            color: white;
            padding: 10px 20px;
            border: none;
            cursor: pointer;
            border-radius: 5px;
        }

        button:hover {
            background: #24558c;
        }

        .delete-button {
            background: #b22222;
        }

        .delete-button:hover {
            background: #8b0000;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 25px;
        }

        th, td {
            border: 1px solid #ddd;
            padding: 12px;
            text-align: center;
        }

        th {
            background: #17365d;
            color: white;
        }

        .message {
            padding: 12px;
            border-radius: 5px;
            margin: 15px 0;
        }

        .success {
            background: #dff0d8;
            color: #256029;
        }

        .error {
            background: #f8d7da;
            color: #842029;
        }

        .table-container {
            overflow-x: auto;
        }

        @media(max-width: 600px) {

            .container {
                width: 95%;
                padding: 15px;
            }

        }

    </style>

</head>

<body>

<header>

    <h1>
        <?php
        echo htmlspecialchars(
            $business_name,
            ENT_QUOTES,
            "UTF-8"
        );
        ?>
    </h1>

    <h2>Category Management</h2>

</header>

<div class="container">

    <p>
        <a href="dashboard.php">Back to Dashboard</a>
    </p>

    <h2>Add New Category</h2>

    <?php if ($message !== "") { ?>

        <div class="message <?php echo htmlspecialchars($message_type); ?>">

            <?php
            echo htmlspecialchars(
                $message,
                ENT_QUOTES,
                "UTF-8"
            );
            ?>

        </div>

    <?php } ?>


    <!-- ADD CATEGORY FORM -->

    <form method="POST" action="categories.php">

        <input
            type="hidden"
            name="csrf_token"
            value="<?php
            echo htmlspecialchars(
                $_SESSION["csrf_token"],
                ENT_QUOTES,
                "UTF-8"
            );
            ?>"
        >

        <input
            type="text"
            name="category_name"
            placeholder="Enter Category Name"
            maxlength="100"
            required
        >

        <button type="submit" name="add_category">
            Add Category
        </button>

    </form>


    <h2>Available Categories</h2>

    <div class="table-container">

        <table>

            <tr>
                <th>ID</th>
                <th>Category Name</th>
                <th>Action</th>
            </tr>

            <?php if ($result && $result->num_rows > 0) { ?>

                <?php while ($row = $result->fetch_assoc()) { ?>

                    <tr>

                        <td>
                            <?php echo (int)$row["category_id"]; ?>
                        </td>

                        <td>
                            <?php
                            echo htmlspecialchars(
                                $row["category_name"],
                                ENT_QUOTES,
                                "UTF-8"
                            );
                            ?>
                        </td>

                        <td>

                            <form
                                method="POST"
                                action="categories.php"
                                onsubmit="return confirm('Delete this category?');"
                            >

                                <input
                                    type="hidden"
                                    name="csrf_token"
                                    value="<?php
                                    echo htmlspecialchars(
                                        $_SESSION["csrf_token"],
                                        ENT_QUOTES,
                                        "UTF-8"
                                    );
                                    ?>"
                                >

                                <input
                                    type="hidden"
                                    name="category_id"
                                    value="<?php echo (int)$row["category_id"]; ?>"
                                >

                                <button
                                    type="submit"
                                    name="delete_category"
                                    class="delete-button"
                                >
                                    Delete
                                </button>

                            </form>

                        </td>

                    </tr>

                <?php } ?>

            <?php } else { ?>

                <tr>
                    <td colspan="3">No categories found.</td>
                </tr>

            <?php } ?>

        </table>

    </div>

</div>

</body>

</html>

<?php
$conn->close();
?>