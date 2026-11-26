#include <iostream>
#include <string>
#include "../../sdk/LegitAuth.hpp"

int main()
{
    LegitAuth::LegitAuthApp app("YourAppName", "YourOwnerId", "YourAppSecret", "1.0");
    app.init();

    std::string key;
    std::cout << "Enter License Key: ";
    std::cin >> key;

    if (app.license(key)) {
        std::cout << "Authorized! User: " << app.user_data.username << std::endl;
    } else {
        std::cout << "Error: " << app.response.message << std::endl;
    }

    return 0;
}
