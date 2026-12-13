-- Migration 002: budgets per spending category (Budget page)
--
-- mysql_init.sql only runs when the MySQL data volume is first created, so
-- databases that already exist need this run once by hand:
--
--   docker compose exec -T mysql sh -c 'mysql -u root -p"$MYSQL_ROOT_PASSWORD" debtsetgo' < migrations/002_category_budgets.sql
--
-- (In PowerShell, which has no "<": Get-Content migrations/002_category_budgets.sql | docker compose exec -T mysql sh -c 'mysql -u root -p"$MYSQL_ROOT_PASSWORD" debtsetgo')
--
-- Safe to run more than once.

CREATE TABLE IF NOT EXISTS category_budgets (
    category_budget_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    category        VARCHAR(100) NOT NULL,
    effective_month DATE NOT NULL,            -- always the 1st of the month
    amount          DECIMAL(12,2) NOT NULL,   -- monthly limit; 0 = no budget from this month on
    updated_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id)
        ON DELETE CASCADE,
    UNIQUE KEY unique_budget_per_category_month (user_id, category, effective_month)
) ENGINE=InnoDB;
