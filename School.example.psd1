@{
    ADDomain = 'ad.school.example'
    UpnSuffix = 'school.example'
    ADUsersOU = 'School Accounts'
    ADStudentsOU = 'Learners'
    GoogleDomain = 'school.example'
    GoogleCustomerId = 'REPLACE_CUSTOMER_ID'
    GoogleStaffRoot = '/Employees'
    StateFolderName = 'HybridProvisioning'
    StaffRoles = @{
        'Instructional Staff' = @('Instructional Staff Group')
        'Provisioning Test' = @('Provisioning Test Group')
    }
    ExtraStaffGoogleOUs = @('/Employees/Provisioning Test/Test Accounts')
    SimulationTest = @{
        ADRole = 'Provisioning Test'
        GoogleOU = '/Employees/Provisioning Test/Test Accounts'
        UsernamePrefix = 'zzdemo'
    }
    StudentGrades = @(
        @{ Grade = 0; Label = 'Kindergarten'; SchoolOU = 'Elementary Grades'; GradeOU = 'Year 0'; Group = 'Year 0 Learners'; GoogleOU = '/Learners/Elementary Grades/Year 0' }
        @{ Grade = 1; Label = 'Grade 1'; SchoolOU = 'Elementary Grades'; GradeOU = 'Year 1'; Group = 'Year 1 Learners'; GoogleOU = '/Learners/Elementary Grades/Year 1' }
        @{ Grade = 2; Label = 'Grade 2'; SchoolOU = 'Elementary Grades'; GradeOU = 'Year 2'; Group = 'Year 2 Learners'; GoogleOU = '/Learners/Elementary Grades/Year 2' }
        @{ Grade = 3; Label = 'Grade 3'; SchoolOU = 'Elementary Grades'; GradeOU = 'Year 3'; Group = 'Year 3 Learners'; GoogleOU = '/Learners/Elementary Grades/Year 3' }
        @{ Grade = 4; Label = 'Grade 4'; SchoolOU = 'Elementary Grades'; GradeOU = 'Year 4'; Group = 'Year 4 Learners'; GoogleOU = '/Learners/Elementary Grades/Year 4' }
        @{ Grade = 5; Label = 'Grade 5'; SchoolOU = 'Elementary Grades'; GradeOU = 'Year 5'; Group = 'Year 5 Learners'; GoogleOU = '/Learners/Elementary Grades/Year 5' }
        @{ Grade = 6; Label = 'Grade 6'; SchoolOU = 'Secondary Grades'; GradeOU = 'Year 6'; Group = 'Year 6 Learners'; GoogleOU = '/Learners/Secondary Grades/Year 6' }
        @{ Grade = 7; Label = 'Grade 7'; SchoolOU = 'Secondary Grades'; GradeOU = 'Year 7'; Group = 'Year 7 Learners'; GoogleOU = '/Learners/Secondary Grades/Year 7' }
        @{ Grade = 8; Label = 'Grade 8'; SchoolOU = 'Secondary Grades'; GradeOU = 'Year 8'; Group = 'Year 8 Learners'; GoogleOU = '/Learners/Secondary Grades/Year 8' }
    )
    ApprovedDistributionGroupDNs = @()
    OptionalStaffGroups = @()
    OptionalStudentGroups = @()
}
