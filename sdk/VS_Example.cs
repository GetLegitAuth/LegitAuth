using System;
using System.Threading.Tasks;
using LegitAuth;

namespace LegitAuthExample
{
    class Program
    {
        static async Task Main(string[] args)
        {
            Console.WriteLine("Initializing LegitAuth...");
            // Initialize static application credentials
            LegitAuthApp.init(
                _name: "MyApp",
                _ownerid: "YOUR_OWNER_ID",
                _secret: "YOUR_SECRET",
                _version: "1.0"
            );

            Console.Write("Username: ");
            string username = Console.ReadLine();
            
            Console.Write("Password: ");
            string password = Console.ReadLine();

            // Perform async login request
            await LegitAuthApp.login(username, password);

            if (LegitAuthApp.response.success)
            {
                Console.WriteLine("Welcome to the premium application!");
                Console.WriteLine($"Developer Message: {LegitAuthApp.dev_message}");
                // Launch main app
            }
            else
            {
                Console.WriteLine($"Access Denied: {LegitAuthApp.response.message}");
            }

            Console.ReadLine();
        }
    }
}
